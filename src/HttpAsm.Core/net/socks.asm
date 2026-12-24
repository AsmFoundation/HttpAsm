; =============================================================================
; socks.asm - (M5's client, C5) a client's side of SOCKS' handshake, without I/O: httpasm_socks_write gives the message
; that is due, httpasm_socks_read takes the answer to it, and so on until the tunnel is open. SOCKS 5 is RFC 1928, its
; user names RFC 1929; SOCKS 4 and 4a have no RFC, and follow the texts their author published (SOCKS4.protocol and
; SOCKS4A.protocol, Ying-Da Lee; https://www.openssh.com/txt/socks4.protocol and socks4a.protocol).
;
;   SOCKS 5:       05 n methods           ->  05 method         methods: 00 none, and 02 user name with a user given
;                  01 n user n password   ->  xx status         (method 02 alone; RFC 1929)
;                  05 01 00 type to port  ->  05 reply 00 type bound port
;   SOCKS 4, 4a:   04 01 port address user 00 [name 00]  ->  00 result port address
;
; One message at a time, each answered before the next is written: RFC 1928 6 has the request follow "the authentication
; negotiations", and servers exist that read one message a time and lose what came with it (microsocks 1.0.5).
;
; Who resolves the origin's name: the proxy. SOCKS 5 takes a name as it takes an address; SOCKS 4a takes one behind an
; address that is none (0.0.0.1); SOCKS 4 takes addresses alone, so a name is refused before anything is sent.
;
; What is read of an answer: its version, its verdict, its length. The address the proxy bound is nobody's concern here. A
; verdict that refuses is read as soon as it is there, whatever of the answer is missing behind it: a proxy that
; refuses closes, and some close early.
;
; The user name and the password are secrets: no branch and no address depends on an octet of theirs, and nothing of them
; is kept - the message goes where the caller says, who wipes it.
; =============================================================================
default rel
%include "httpasm_core.inc"
extern httpasm_ip_parse     ; (rdi = 16 octets, rsi, rdx = a text) -> eax 4 or 16, an address' octets; -1: none

; httpasm_socks.state between a message and the next (HTTPASM_SOCKS_OPEN, 6, is the header's)
SOCKS_START     equ 0       ; the first message is due
SOCKS_METHOD    equ 1       ; an answer is: the method the proxy chose
SOCKS_USER      equ 2       ; a message is: the user name and password
SOCKS_STATUS    equ 3       ; an answer is: whether they will do
SOCKS_REQUEST   equ 4       ; a message is: the request
SOCKS_REPLY     equ 5       ; an answer is: the reply to it
SOCKS_FAILED    equ 7       ; refused, or not understood: nothing is due any more

SOCKS_GRANTED   equ 90      ; SOCKS 4's "request granted"

section .text

; -----------------------------------------------------------------------------
; socks_target: the origin as this version asks for it.
;   In: rbx = socks, rdi = 16 octets of room. Out: eax = 4 or 16 (an address, in the room, network order), 0 (a name), or -1:
;   none of them, or one this version has no way to say. Clobbers rcx, rdx, rsi, rdi, r8-r11 and the flags; writes the
;   room whatever comes out.
; -----------------------------------------------------------------------------
align 16
socks_target:
    push    r12
    mov     r12, rdi
    mov     rsi, [rbx + httpasm_socks.host]
    mov     edx, [rbx + httpasm_socks.host_length]
    test    rsi, rsi
    jz      .none
    test    edx, edx
    jz      .none
    cmp     byte [rsi], '['
    jne     .bare
    ; An IP-literal as a URI has it: an IPv6 address, for an IPvFuture is no address of anybody's.
    cmp     byte [rsi + rdx - 1], ']'
    jne     .none
    sub     edx, 2                          ; ("[" alone: its "]" is missing, so there are two)
    inc     rsi
    call    httpasm_ip_parse
    cmp     eax, 16
    je      .sixteen
    jmp     .none
.bare:
    call    httpasm_ip_parse                ; eax = 4, 16 or -1
    cmp     eax, 16
    je      .sixteen
    cmp     eax, 4
    je      .out
    ; A name.
    cmp     byte [rbx + httpasm_socks.version], HTTPASM_SOCKS_4
    je      .none                           ; the caller resolves it, for SOCKS 4 cannot
    mov     rsi, [rbx + httpasm_socks.host]
    mov     edx, [rbx + httpasm_socks.host_length]
    cmp     edx, 255
    ja      .none                           ; past what one octet counts, and what a DNS name may have
.octet:
    ; Visible ASCII: a NUL would end SOCKS 4a's name early, and U-labels are the caller's to turn into A-labels. A colon is
    ; an IPv6 address' that is none after all, or one with a zone ("fe80::1%eth0"), which means nothing at the proxy.
    movzx   eax, byte [rsi]
    sub     eax, 0x21
    cmp     eax, 0x7E - 0x21
    ja      .none
    cmp     eax, ':' - 0x21
    je      .none
    inc     rsi
    dec     edx
    jnz     .octet
    xor     eax, eax
    jmp     .out
.sixteen:
    cmp     byte [rbx + httpasm_socks.version], HTTPASM_SOCKS_5
    je      .out
    ; SOCKS 4's addresses are IPv4's; an IPv4-mapped one (RFC 4291 2.5.5.2) is.
    cmp     qword [r12], 0
    jne     .none
    cmp     dword [r12 + 8], 0xFFFF0000
    jne     .none
    mov     eax, [r12 + 12]
    mov     [r12], eax
    mov     eax, 4
    jmp     .out
.none:
    mov     eax, -1
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; int httpasm_socks_write(httpasm_socks *socks, uint8_t *out, size_t capacity)
;   The message that is due, into out[0..capacity); HTTPASM_SOCKS_MESSAGE_MAX octets of room fit every one. The first call
;   reads and judges every field of socks marked in, so nothing is sent to a proxy that could not be asked in full.
;   In: rdi, rsi, rdx. Out: eax = its octets, the answer to it due now; 0: none is due - an answer is, or the tunnel is
;   open, or it failed; -1, with the state as it was and nothing in out to send: a version not known; a port of 0; an
;   origin that is no name or address, a name for SOCKS 4, an IPv6 address for 4 or 4a; a user name or a password past
;   255 octets, a password without a user name or for SOCKS 4, a user id for SOCKS 4 or 4a that holds a NUL (it would
;   end there, and what is behind it be read as a name); or too little room.
;   Rows: RFC1928-3-p10 (the methods offered, of its table), RFC1928-3-p14#2 (user names).
;   Clobbers the caller-saved general registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
SW_ADDRESS  equ 0                           ; the origin's address (16)
SW_FRAME    equ 24                          ; four pushes + 24: aligned for the calls

global httpasm_socks_write:function (httpasm_socks_write.end - httpasm_socks_write)
align 16
httpasm_socks_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, SW_FRAME
    mov     rbx, rdi
    mov     r12, rsi                        ; out
    mov     r13, rdx                        ; its room
    movzx   eax, byte [rbx + httpasm_socks.state]
    cmp     eax, SOCKS_START
    je      .start
    cmp     eax, SOCKS_USER
    je      .user
    cmp     eax, SOCKS_REQUEST
    je      .request
    xor     eax, eax                        ; no message is due
    jmp     .out

.start:
    ; ---- Everything the caller said, judged once, before the first octet.
    cmp     word [rbx + httpasm_socks.port], 0
    je      .refused
    mov     ecx, [rbx + httpasm_socks.user_length]
    mov     edx, [rbx + httpasm_socks.password_length]
    cmp     ecx, 255
    ja      .refused
    cmp     edx, 255
    ja      .refused
    test    ecx, ecx
    jnz     .user_given
    test    edx, edx
    jnz     .refused                        ; whose password?
    jmp     .user_judged
.user_given:
    cmp     qword [rbx + httpasm_socks.user], 0
    je      .refused
.user_judged:
    test    edx, edx
    jz      .password_judged
    cmp     qword [rbx + httpasm_socks.password], 0
    je      .refused
.password_judged:
    movzx   eax, byte [rbx + httpasm_socks.version]
    cmp     eax, HTTPASM_SOCKS_5
    je      .version_known
    cmp     eax, HTTPASM_SOCKS_4
    je      .version_4
    cmp     eax, HTTPASM_SOCKS_4A
    jne     .refused
.version_4:
    test    edx, edx
    jnz     .refused                        ; SOCKS 4 has no password: one given would be believed to protect something
.version_known:
    lea     rdi, [rsp + SW_ADDRESS]
    call    socks_target
    test    eax, eax
    js      .refused
    cmp     byte [rbx + httpasm_socks.version], HTTPASM_SOCKS_5
    jne     .request_4

    ; ---- SOCKS 5's greeting: the methods this side can (RFC 1928 3).
    cmp     dword [rbx + httpasm_socks.user_length], 0
    jne     .two_methods
    mov     eax, 3
    cmp     r13, rax
    jb      .refused
    mov     word [r12], 0x0105              ; version 5, one method:
    mov     byte [r12 + 2], 0               ; none required
    jmp     .greeted
.two_methods:
    mov     eax, 4
    cmp     r13, rax
    jb      .refused
    mov     dword [r12], 0x02000205         ; version 5, two methods: none required, user name and password
.greeted:
    mov     byte [rbx + httpasm_socks.state], SOCKS_METHOD
    jmp     .out

    ; ---- The user name and the password (RFC 1929 2).
.user:
    mov     ecx, [rbx + httpasm_socks.user_length]
    mov     edx, [rbx + httpasm_socks.password_length]
    lea     r14d, [rcx + rdx + 3]
    cmp     r13, r14
    jb      .refused
    mov     rdi, r12
    mov     byte [rdi], 1                   ; the negotiation's own version
    mov     [rdi + 1], cl
    add     rdi, 2
    mov     rsi, [rbx + httpasm_socks.user]
    rep     movsb                           ; (every octet alike, whatever it holds)
    mov     [rdi], dl
    inc     rdi
    mov     rsi, [rbx + httpasm_socks.password]
    mov     ecx, edx
    rep     movsb
    mov     byte [rbx + httpasm_socks.state], SOCKS_STATUS
    jmp     .written

    ; ---- SOCKS 5's request: CONNECT (RFC 1928 4), to an address, or to a name the proxy resolves.
.request:
    lea     rdi, [rsp + SW_ADDRESS]
    call    socks_target                    ; (as at the start: 4, 16, or 0)
    mov     r8d, eax
    mov     ecx, 0x01                       ; the address' type: IPv4
    mov     edx, 0x04                       ; IPv6
    cmp     eax, 16
    cmove   ecx, edx
    lea     r14d, [r8 + 6]                  ; four octets, the address, the port
    test    eax, eax
    jnz     .request_sized
    mov     ecx, 0x03                       ; a name, its length before it
    mov     r8d, [rbx + httpasm_socks.host_length]
    lea     r14d, [r8 + 7]
.request_sized:
    cmp     r13, r14
    jb      .refused
    mov     rdi, r12
    mov     word [rdi], 0x0105              ; version 5, CONNECT
    mov     byte [rdi + 2], 0
    mov     [rdi + 3], cl
    add     rdi, 4
    lea     rsi, [rsp + SW_ADDRESS]
    cmp     ecx, 0x03
    jne     .request_to
    mov     [rdi], r8b
    inc     rdi
    mov     rsi, [rbx + httpasm_socks.host]
.request_to:
    mov     ecx, r8d
    rep     movsb
    mov     ax, [rbx + httpasm_socks.port]
    xchg    al, ah                          ; network order
    mov     [rdi], ax
    mov     byte [rbx + httpasm_socks.state], SOCKS_REPLY
    jmp     .written

    ; ---- SOCKS 4's request, its first message and its last: eax = 4 (an address) or 0 (4a's name).
.request_4:
    mov     ecx, [rbx + httpasm_socks.user_length]
    lea     r14d, [rcx + 9]                 ; version, command, port, address, the user id and its NUL
    mov     edx, [rbx + httpasm_socks.host_length]
    lea     r8d, [r14 + rdx + 1]            ; and the name with its own
    mov     r9d, [rsp + SW_ADDRESS]
    test    eax, eax
    jnz     .request_4_sized
    mov     r14d, r8d
    mov     r9d, 0x01000000                 ; 0.0.0.1: no address, a name follows (SOCKS4A.protocol)
.request_4_sized:
    cmp     r13, r14
    jb      .refused
    mov     rdi, r12
    mov     r8d, eax                        ; (kept over the port's octets)
    mov     word [rdi], 0x0104              ; version 4, CONNECT
    mov     ax, [rbx + httpasm_socks.port]
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     [rdi + 4], r9d
    add     rdi, 8
    ; The user id, and whether it holds a NUL: every octet is looked at, and one verdict over all of them decides at the
    ; end, without a branch.
    xor     r10d, r10d                      ; below 0 once a NUL was among them
    mov     rsi, [rbx + httpasm_socks.user]
.user_id:
    test    ecx, ecx
    jz      .user_id_over
    movzx   eax, byte [rsi]
    mov     [rdi], al
    dec     eax                             ; (below 0 for a NUL alone)
    or      r10d, eax
    inc     rsi
    inc     rdi
    dec     ecx
    jmp     .user_id
.user_id_over:
    mov     byte [rdi], 0
    inc     rdi
    test    r8d, r8d
    jnz     .request_4_whole
    mov     rsi, [rbx + httpasm_socks.host]
    mov     ecx, edx
    rep     movsb
    mov     byte [rdi], 0
.request_4_whole:
    mov     ecx, SOCKS_REPLY
    mov     edx, -1
    HA_DECLASSIFY r10                       ; its sign alone counts: whether the user id holds a NUL, which the caller is told
    test    r10d, r10d
    cmovs   r14d, edx                       ; refused, and
    mov     edx, SOCKS_START                ; (a mov leaves the flags)
    cmovs   ecx, edx                        ; as if it had not been asked
    mov     [rbx + httpasm_socks.state], cl
.written:
    mov     eax, r14d
    jmp     .out
.refused:
    mov     eax, -1
.out:
    add     rsp, SW_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_socks_read(httpasm_socks *socks, const uint8_t *in, size_t length)
;   The answer that is due, from in[0..length), which may hold only its beginning: call again with more behind it. Octets
;   past the answer are not SOCKS': after the last answer (.state is HTTPASM_SOCKS_OPEN) they are the tunnel's first.
;   In: rdi, rsi, rdx. Out: eax = the answer's octets, taken: a message is due, or the tunnel is open; 0: more of it is
;   needed, or no answer is due; or below 0 what refused, as httpasm.h has every code in words:
;     -(HTTPASM_ERROR_PROXY_SOCKS_METHOD + method)   none of the methods offered will do (0xFF), or one not offered
;     -(HTTPASM_ERROR_PROXY_SOCKS_USER + status)     the user name and password will not
;     -(HTTPASM_ERROR_PROXY_SOCKS5 + reply)          RFC 1928 6's reply
;     -(HTTPASM_ERROR_PROXY_SOCKS4 + result)         SOCKS 4's
;     -HTTPASM_ERROR_PROXY_SOCKS_ANSWER              an answer that is none of SOCKS'
;   After a refusal nothing is due: close the connection (RFC1928-3-p8).
;   Clobbers rax, rcx, rdx, r8 and the flags. Reads in[0..length) alone.
; -----------------------------------------------------------------------------
global httpasm_socks_read:function (httpasm_socks_read.end - httpasm_socks_read)
align 16
httpasm_socks_read:
    movzx   ecx, byte [rdi + httpasm_socks.state]
    cmp     ecx, SOCKS_METHOD
    je      .method
    cmp     ecx, SOCKS_STATUS
    je      .status
    cmp     ecx, SOCKS_REPLY
    je      .reply
.more:
    xor     eax, eax
    ret

.method:
    test    rdx, rdx
    jz      .more
    cmp     byte [rsi], 5
    jne     .no_answer
    cmp     rdx, 2
    jb      .more
    movzx   ecx, byte [rsi + 1]
    mov     r8d, SOCKS_REQUEST
    test    ecx, ecx
    jz      .two                            ; none required
    cmp     ecx, 2
    jne     .no_method
    cmp     dword [rdi + httpasm_socks.user_length], 0
    je      .no_method                      ; a user name, which was not offered
    mov     r8d, SOCKS_USER
.two:
    mov     [rdi + httpasm_socks.state], r8b
    mov     eax, 2
    ret
.no_method:
    add     ecx, HTTPASM_ERROR_PROXY_SOCKS_METHOD
    jmp     .refused

.status:
    ; (Its first octet is the negotiation's version, 1; servers that say another there and mean success exist, and "a STATUS
    ; field of X'00' indicates success", RFC 1929 2: the status decides, as it does for curl.)
    cmp     rdx, 2
    jb      .more
    movzx   ecx, byte [rsi + 1]
    mov     r8d, SOCKS_REQUEST
    test    ecx, ecx
    jz      .two
    add     ecx, HTTPASM_ERROR_PROXY_SOCKS_USER
    jmp     .refused

.reply:
    test    rdx, rdx
    jz      .more
    movzx   ecx, byte [rsi]
    cmp     byte [rdi + httpasm_socks.version], HTTPASM_SOCKS_5
    jne     .reply_4
    cmp     ecx, 5
    jne     .no_answer
    cmp     rdx, 2
    jb      .more
    movzx   ecx, byte [rsi + 1]
    test    ecx, ecx
    jnz     .refused_5
    cmp     rdx, 5
    jb      .more                           ; (every reply has ten octets or more, but one that binds a short name)
    ; The address it bound: skipped, by its type.
    movzx   ecx, byte [rsi + 3]
    mov     eax, 10
    cmp     ecx, 0x01                       ; IPv4
    je      .sized
    mov     eax, 22
    cmp     ecx, 0x04                       ; IPv6
    je      .sized
    cmp     ecx, 0x03                       ; a name, its length first
    jne     .no_answer
    movzx   eax, byte [rsi + 4]
    add     eax, 7
.sized:
    cmp     rdx, rax
    jb      .more
    mov     byte [rdi + httpasm_socks.state], HTTPASM_SOCKS_OPEN
    ret
.refused_5:
    add     ecx, HTTPASM_ERROR_PROXY_SOCKS5
    jmp     .refused

.reply_4:
    ; "VN is the version of the reply code and should be 0"; a 4 there is a server's slip, anything else another protocol.
    test    ecx, ~4
    jnz     .no_answer
    cmp     rdx, 2
    jb      .more
    movzx   ecx, byte [rsi + 1]
    cmp     ecx, SOCKS_GRANTED
    jne     .refused_4
    mov     eax, 8
    jmp     .sized
.refused_4:
    add     ecx, HTTPASM_ERROR_PROXY_SOCKS4
    jmp     .refused

.no_answer:
    mov     ecx, HTTPASM_ERROR_PROXY_SOCKS_ANSWER
.refused:
    mov     byte [rdi + httpasm_socks.state], SOCKS_FAILED
    mov     eax, ecx
    neg     eax
    ret
.end:
