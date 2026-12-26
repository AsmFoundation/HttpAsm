; =============================================================================
; seal.asm - (M5's client, C5) what a client has to say over TLS, sealed in whole records: the blocking client's requests (client.asm) and the workers'
; (upstream.asm, uh2.asm).
;
; The engine's own output holds a handshake's messages, some 10 KiB of them with the library's sizes. A request without a content, or with a small one,
; fits in there. A content of 1 MiB went through it in 98 records with a send for each, where a record may hold 16 KiB and one send takes four of them:
; .NET's handler, which makes 33, needed half the processor time (2026-12-26, docs/DESIGN.md, section 7, "C5, uploads over TLS"). The server had been
; through that in M2 (tls.asm, tls_fill), and this is its answer for the other side:
;   - What the engine's output may not be able to take at once goes into a buffer of its own (tlsc.tout_bulk, SEAL_ROOM octets). It is made for the first
;     such octets and given back once everything left (ha_seal_end), so that no connection waits for an answer, or idles, with one.
;   - Its records go first, and behind them what lies in the engine's output: the engine seals into another's buffer only while its own output is empty
;     (httpasm_tls13_send_to), so whatever is found there - a KeyUpdate, an alert, close_notify - was queued later.
;   - Where there is no memory for it, the engine's output has to do, with more and smaller records.
; Its callers see one output: ha_sealed and ha_sealed_sent are httpasm_tls13_output and httpasm_tls13_output_done for the two together.
;
; A client's layer uses tlsc.tout_bulk, .tout_len and .tout_sent alone. The records in the buffer are what the network sees: nothing is wiped.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

SEAL_ROOM           equ TLS_OUT_BULK + 256  ; four whole records (a send takes 64 KiB at a time), and one of the few octets that four records of a layer
                                            ; above (an origin's TLS inside a proxy's) are longer than their contents
SEAL_SLACK          equ 128                 ; what the engine's output needs beside the content of a head's record and a small body's: their headers and
                                            ; tags, 29 octets each at the most, and the 64 that it keeps for an alert

section .text

; -----------------------------------------------------------------------------
; ha_seal: a request's octets into records that wait for the socket: as many as there is room for, one record at the most. Its callers go on until they
;   have nothing left or there is no more room, and only then send (ha_sealed), so that a head and a small content leave together and a large content
;   64 KiB at a time.
;   In: rdi = the layer (struc tlsc), rsi = the octets, rdx = how many (> 0), rcx = how many the caller has in all, these among them: by that the first of
;   them go into the engine's output or into the buffer. Out: rax = the octets taken; 0: what is sealed goes first - there is no room, or the engine has a
;   KeyUpdate to send before them -; -1: the engine takes none any more (it failed, or said close_notify), as httpasm_tls13_send.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_seal:function hidden (ha_seal.end - ha_seal)
align 16
ha_seal:
    mov     rax, [rdi + httpasm_tls13_connection.output_capacity]
    sub     rax, SEAL_SLACK                 ; (never below 0: a hello alone is longer)
    cmp     rcx, rax
    ja      .buffered
    cmp     qword [rdi + tlsc.tout_len], 0
    je      httpasm_tls13_send              ; (a tail call) little, and no records in the buffer that it could leave with
.buffered:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; [rsp] what a record's octets came to; three pushes + 16: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     rcx, [rbx + tlsc.tout_bulk]
    test    rcx, rcx
    jz      .make
.place:
    ; One record, and only where it fits whole: cut to the buffer's last octets it would be one more of the small records that this is here to avoid. It is
    ; measured with the larger overhead of the two versions, as tls_fill does: a TLS 1.2 record is never cut by 7 octets for want of it.
    mov     edx, 16384
    cmp     r13, rdx
    cmovb   rdx, r13                        ; its content
    lea     r8, [rdx + TLS_RECORD_MAX - 16384]  ; its octets
    mov     rax, [rbx + tlsc.tout_len]
    mov     r9d, SEAL_ROOM
    sub     r9, rax
    cmp     r9, r8
    jb      .full
    add     rcx, rax                        ; behind the ones that lie there
    mov     rdi, rbx
    mov     rsi, r12
    mov     r9, rsp
    call    httpasm_tls13_send_to           ; rax = the content it took, [rsp] = the records' octets (a peer's small record_size_limit makes several)
    test    rax, rax
    jle     .out
    mov     rcx, [rsp]
    add     [rbx + tlsc.tout_len], rcx
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret
.full:
    xor     eax, eax
    jmp     .out
.make:
    mov     edi, SEAL_ROOM
    call    malloc wrt ..plt
    mov     [rbx + tlsc.tout_bulk], rax
    mov     rcx, rax
    test    rax, rax
    jnz     .place
    mov     rdi, rbx                        ; no memory: as much as the engine's output takes, and it is asked again for the next octets
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_tls13_send
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_sealed: the octets that are to go to the socket next: the buffer's, then the engine's own output (httpasm_tls13_output, whose contract this is).
;   In: rdi = the layer, rsi = where their address goes. Out: rax = how many (0: everything left). Clobbers rcx, and what httpasm_tls13_output does.
; -----------------------------------------------------------------------------
global ha_sealed:function hidden (ha_sealed.end - ha_sealed)
align 16
ha_sealed:
    mov     rax, [rdi + tlsc.tout_len]
    test    rax, rax
    jz      httpasm_tls13_output            ; (a tail call)
    mov     rcx, [rdi + tlsc.tout_sent]
    sub     rax, rcx                        ; (never 0: with its last octet the buffer is empty again)
    add     rcx, [rdi + tlsc.tout_bulk]
    mov     [rsi], rcx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_sealed_sent: some of the octets that ha_sealed named are gone (httpasm_tls13_output_done, whose contract this is).
;   In: rdi = the layer, rsi = how many, no more than it named; nothing was sealed in between. Clobbers rax, rsi, and what httpasm_tls13_output_done does.
; -----------------------------------------------------------------------------
global ha_sealed_sent:function hidden (ha_sealed_sent.end - ha_sealed_sent)
align 16
ha_sealed_sent:
    mov     rax, [rdi + tlsc.tout_len]
    test    rax, rax
    jz      httpasm_tls13_output_done       ; (a tail call)
    add     rsi, [rdi + tlsc.tout_sent]
    mov     [rdi + tlsc.tout_sent], rsi
    cmp     rsi, rax
    jb      .out
    xor     eax, eax
    mov     [rdi + tlsc.tout_len], rax
    mov     [rdi + tlsc.tout_sent], rax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_sealed_waits: how many octets wait for the socket in all, in this layer and in those below it, whose records hold this one's (uh2_lingers).
;   In: rdi = the layer. Out: rcx. Clobbers rdi besides, and nothing else: its caller has the rest in use.
; -----------------------------------------------------------------------------
global ha_sealed_waits:function hidden (ha_sealed_waits.end - ha_sealed_waits)
align 16
ha_sealed_waits:
    xor     ecx, ecx
.layer:
    add     rcx, [rdi + tlsc.tout_len]
    sub     rcx, [rdi + tlsc.tout_sent]
    add     rcx, [rdi + httpasm_tls13_connection.output_end]
    sub     rcx, [rdi + httpasm_tls13_connection.output_start]
    mov     rdi, [rdi + tlsc.under]
    test    rdi, rdi
    jnz     .layer
    ret
.end:

; -----------------------------------------------------------------------------
; ha_seal_end: the buffer given back, where there is one and nothing waits in it: what there was to say is said, and the next request may be a while.
;   In: rdi = the layer. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_seal_end:function hidden (ha_seal_end.end - ha_seal_end)
align 16
ha_seal_end:
    cmp     qword [rdi + tlsc.tout_len], 0
    jne     .out
    mov     rax, rdi
    mov     rdi, [rax + tlsc.tout_bulk]
    test    rdi, rdi
    jz      .out
    mov     qword [rax + tlsc.tout_bulk], 0
    jmp     free wrt ..plt                  ; (a tail call)
.out:
    ret
.end:
