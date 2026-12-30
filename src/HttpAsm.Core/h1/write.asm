; =============================================================================
; h1/write.asm - HTTP/1.1 messages out: httpasm_h1_write_response (a server's head),
; httpasm_h1_write_request (a client's head), httpasm_h1_write_chunk and
; httpasm_h1_write_last_chunk (the chunked coding).
;
; The writers own the framing. A caller describes the body (its length, or none known) and the
; writer picks the fields and reports the choice. A caller's own Content-Length,
; Transfer-Encoding, Connection or (requests) Host field is refused (HTTPASM_ERROR_FRAMING_FIELD),
; and so is a TE but a request's "trailers": a message can never carry two framings. Every input is checked before anything is written:
; a refusal leaves the output untouched.
;
; Rules, by registry row (specs/requirements.tsv):
;   - No Content-Length or Transfer-Encoding in a 1xx or 204 response, nor in a 2xx to CONNECT
;     (RFC9110-8.6-8#1, #2; RFC9112-6.1-10#1, #2). A 304 gets neither either: both are optional
;     there (RFC9110-8.6-7#1, RFC9112-6.1-9).
;   - HEAD: Content-Length when the caller gives the length its GET would carry
;     (RFC9110-8.6-6#1), no body.
;   - 205 carries no content (RFC9110-15.3.6-3): Content-Length: 0 only; a body, or one of
;     unknown length, is refused (HTTPASM_ERROR_STATUS).
;   - A body of unknown length: chunked for HTTP/1.1. HTTP/1.0 never gets Transfer-Encoding
;     (RFC9112-6.1-13#2), so the body runs to the connection's close instead.
;   - Date on final responses when the caller supplies the clock's value (RFC 9110 6.6.1).
;   - (M4 step 7d) Alt-Svc on final responses when the caller supplies a value (the server's HTTP/3
;     advertisement, RFC 7838 3 and RFC 9114 3.1.1) and the caller's fields carry none: a field list
;     holding both an alternative and "clear" would be invalid (RFC 7838 3), so the caller's wins.
;   - Connection: close when the connection closes after the response (RFC9112-9.6-1,
;     RFC9112-9.6-6#2); keep-alive for a persisting HTTP/1.0 connection.
;   - Field values are sent as valid field-value: no CTL but HTAB, no leading or trailing
;     whitespace (RFC9110-2.2-5#1).
;   - Requests put Host first (RFC9110-7.2-4#2) and carry exactly one framing.
;   - (M5's client, C5) TE goes in a request alone and as "trailers" alone: any other t-coding asks for a transfer coding, and
;     nothing here undoes one but chunked, so the content would come as it was coded. The connection option it needs goes with
;     it, so that the next hop keeps it to itself (RFC9110-10.1.4-6).
;   - (M5's client, C5) A request for an HTTP proxy (HTTPASM_REQUEST_ABSOLUTE) names its target whole:
;     "http://", the authority and an origin-form target (RFC9112-3.2.2-1), "*" as the authority alone
;     (3.2.4), Host all the same (RFC9112-3.2.2-6).
; Return values: > 0 the octets written; 0 the output was too small (nothing usable written);
; < 0 -HTTPASM_ERROR_* (nothing written).
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
%include "generated/status.inc"             ; ha_status_line, ha_status_text

s_http11:       db "HTTP/1.1 "
s_http11_len    equ $ - s_http11
s_request_tail: db " HTTP/1.1", 13, 10
s_request_tail_len equ $ - s_request_tail
s_date:         db "Date: "
s_date_len      equ $ - s_date
s_alt_svc:      db "Alt-Svc: "                  ; (M4 step 7d)
s_alt_svc_len   equ $ - s_alt_svc
s_length:       db "Content-Length: "
s_length_len    equ $ - s_length
s_chunked:      db "Transfer-Encoding: chunked", 13, 10
s_chunked_len   equ $ - s_chunked
s_close:        db "Connection: close", 13, 10
s_close_len     equ $ - s_close
s_close_te:     db "Connection: close, TE", 13, 10 ; (M5's client, C5)
s_close_te_len  equ $ - s_close_te
s_te:           db "Connection: TE", 13, 10
s_te_len        equ $ - s_te
s_keep_alive:   db "Connection: keep-alive", 13, 10
s_keep_alive_len equ $ - s_keep_alive
s_expect:       db "Expect: 100-continue", 13, 10
s_expect_len    equ $ - s_expect
s_host:         db "Host: "
s_host_len      equ $ - s_host
s_http_uri:     db "http://"                    ; (M5's client, C5)
s_http_uri_len  equ $ - s_http_uri
s_colon:        db ": "
s_crlf:         db 13, 10
s_space_crlf:   db " ", 13, 10
s_last_chunk:   db "0", 13, 10
s_hex_digits:   db "0123456789abcdef"

; The fields each writer owns. A caller's field with one of these ids is refused.
WR_RESPONSE     equ 0
WR_REQUEST      equ 1
WR_TRAILER      equ 2
WR_H2_RESPONSE  equ 3       ; an HTTP/2 response: as WR_RESPONSE, and Upgrade too (RFC 9113 8.2.2)

section .text

; -----------------------------------------------------------------------------
; wr_put: append rsi[0..rdx) at the cursor.
;   In: rbx = cursor, r13 = the output's end, rsi, rdx; the source must not overlap the
;   output from the cursor on (callers copy constants, the caller's fields and stack buffers).
;   Out: rbx advanced, CF clear; or CF set when the output is full (nothing appended).
;   Clobbers rcx, rdi, rsi, xmm0, xmm1.
;   The pieces are short (a name, ": ", a value, CRLF), and rep movsb's start-up cost, tens of
;   cycles, was most of each one: two moves of the size class instead, the second ending at the
;   piece's end (they overlap when the length is between sizes), and for 16 octets and more a
;   16-octet loop with an overlapping last step. Reads exactly rsi[0..rdx), writes exactly
;   rbx[0..rdx).
; -----------------------------------------------------------------------------
align 16
wr_put:
    mov     rcx, r13
    sub     rcx, rbx
    cmp     rcx, rdx
    jb      .full                           ; CF is set by the compare
    cmp     rdx, 16
    jae     .long
    cmp     edx, 8
    jae     .eight
    cmp     edx, 4
    jae     .four
    cmp     edx, 2
    jae     .two
    test    edx, edx
    jz      .done
    movzx   ecx, byte [rsi]                 ; one octet
    mov     [rbx], cl
    jmp     .done
.two:                                       ; 2-3 octets
    movzx   ecx, word [rsi]
    movzx   edi, word [rsi + rdx - 2]
    mov     [rbx], cx
    mov     [rbx + rdx - 2], di
    jmp     .done
.four:                                      ; 4-7 octets
    mov     ecx, [rsi]
    mov     edi, [rsi + rdx - 4]
    mov     [rbx], ecx
    mov     [rbx + rdx - 4], edi
    jmp     .done
.eight:                                     ; 8-15 octets
    mov     rcx, [rsi]
    mov     rdi, [rsi + rdx - 8]
    mov     [rbx], rcx
    mov     [rbx + rdx - 8], rdi
    jmp     .done
.long:                                      ; 16 octets and more
    movdqu  xmm0, [rsi + rdx - 16]          ; the last 16, stored after the loop
    xor     ecx, ecx
.step:
    movdqu  xmm1, [rsi + rcx]
    movdqu  [rbx + rcx], xmm1
    add     rcx, 16
    lea     rdi, [rcx + 16]
    cmp     rdi, rdx
    jbe     .step
    movdqu  [rbx + rdx - 16], xmm0          ; overlaps the last whole step when needed
.done:
    add     rbx, rdx
    clc
    ret
.full:
    stc
    ret

; -----------------------------------------------------------------------------
; wr_decimal / wr_hex: append rax in decimal / lower-case hex, no leading zeros ("0" for 0).
;   In: rbx, r13 as wr_put; rax. Out: as wr_put. Clobbers rax, rcx, rdx, rsi, rdi, r8, r9,
;   xmm0, xmm1.
;   The digits are built backwards in a 32-octet stack buffer (a u64 has at most 20 decimal or
;   16 hex digits), then appended in one wr_put. A decimal digit divides by 10 through a
;   multiplication: x / 10 = (x * 0xCCCCCCCCCCCCCCCD) >> 67 for every 64-bit x (the high half of
;   the product shifted by 3), where div cost 20-40 cycles a digit on the Content-Length of
;   every response.
; -----------------------------------------------------------------------------
align 16
wr_decimal:
    sub     rsp, 40                         ; 32 for the digits, 8 keeps the stack aligned
    lea     r8, [rsp + 32]                  ; one past the last digit
    mov     r9, r8
    mov     rcx, 0xCCCCCCCCCCCCCCCD         ; ceil(2^67 / 10)
.digit:
    mov     rsi, rax                        ; x
    mul     rcx                             ; rdx = the high half of x * ceil(2^67 / 10)
    shr     rdx, 3                          ; q = x / 10
    lea     rax, [rdx + rdx * 4]
    add     rax, rax                        ; q * 10
    sub     rsi, rax                        ; x - q * 10: the digit
    add     sil, '0'
    dec     r9
    mov     [r9], sil
    mov     rax, rdx                        ; on to q
    test    rax, rax
    jnz     .digit
    mov     rsi, r9
    mov     rdx, r8
    sub     rdx, r9
    call    wr_put
    lea     rsp, [rsp + 40]                 ; lea keeps the flags wr_put left
    ret

align 16
wr_hex:
    sub     rsp, 40
    lea     r8, [rsp + 32]
    mov     r9, r8
    lea     rsi, [rel s_hex_digits]
.digit:
    mov     ecx, eax
    and     ecx, 15
    movzx   ecx, byte [rsi + rcx]
    dec     r9
    mov     [r9], cl
    shr     rax, 4
    jnz     .digit
    mov     rsi, r9
    mov     rdx, r8
    sub     rdx, r9
    call    wr_put
    lea     rsp, [rsp + 40]
    ret

; -----------------------------------------------------------------------------
; wr_check_fields (also ha_check_fields, for the driver's HTTP/2 responses): are
; fields[0..count) fit to send?
;   In: rdi = fields, esi = count, edx = WR_RESPONSE, WR_REQUEST, WR_TRAILER or WR_H2_RESPONSE.
;   Out: eax = 0, or HTTPASM_ERROR_FIELD_NAME (not a token), _FIELD_VALUE (a CTL, or whitespace
;   at an end), _FRAMING_FIELD (an id the writer owns, or a TE but a request's "trailers"); ecx = 1 when a Date field is among
;   them, (M4 step 7d) edx = 1 when an Alt-Svc field is, (M5's client, C5) plus 2 when a request's TE is (all meaningful with
;   eax 0 alone: a writer leaves out its own of the first two then, and adds the option that TE needs). Clobbers rsi, rdi,
;   r8-r11, xmm0-xmm6 and the flags. Keeps rbx, rbp, r12-r15.
;   One rule set for every version's responses: a field HTTP/1.1 would refuse to send is
;   refused in HTTP/2 too, so a handler cannot behave differently per version by accident.
; -----------------------------------------------------------------------------
global ha_check_fields:function hidden
align 16
ha_check_fields:
wr_check_fields:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi                        ; the record
    mov     r13d, esi                       ; the records left
    mov     r14d, edx                       ; the kind of message
    xor     r15d, r15d                      ; bit 0: a Date field seen; (7d) bit 1: an Alt-Svc field; (C5) bit 2: TE
.field:
    test    r13d, r13d
    jz      .ok
    ; The name: a token. The id the caller set is not trusted: it is looked up again.
    mov     rdi, [r12 + httpasm_field.name]
    mov     esi, [r12 + httpasm_field.name_length]
    test    esi, esi
    jz      .bad_name
    call    ha_token_length                 ; 16 octets a step from v2 (rdi, rsi kept)
    cmp     rax, rsi
    jne     .bad_name
    call    ha_field_lookup                 ; eax = the id (rdi, rsi kept)
    cmp     eax, HA_FIELD_DATE
    jne     .not_date
    or      r15d, 1
.not_date:
    cmp     eax, HA_FIELD_ALT_SVC           ; (M4 step 7d: the caller's own advertisement, or its "clear")
    jne     .owned
    or      r15d, 2
.owned:
    cmp     eax, HA_FIELD_CONTENT_LENGTH
    je      .framing
    cmp     eax, HA_FIELD_TRANSFER_ENCODING
    je      .framing
    cmp     eax, HA_FIELD_CONNECTION
    je      .framing
    cmp     eax, HA_FIELD_KEEP_ALIVE
    je      .framing
    cmp     eax, HA_FIELD_PROXY_CONNECTION
    je      .framing
    cmp     eax, HA_FIELD_TE
    je      .te
    cmp     r14d, WR_RESPONSE
    je      .value
    cmp     r14d, WR_H2_RESPONSE
    jne     .request_rules
    cmp     eax, HA_FIELD_UPGRADE           ; connection-specific in HTTP/2 (RFC9113-8.2.2-1)
    je      .framing
    jmp     .value
.request_rules:
    cmp     eax, HA_FIELD_HOST              ; requests and trailers: Host is the writer's
    je      .framing
    cmp     eax, HA_FIELD_EXPECT
    je      .framing
    cmp     eax, HA_FIELD_UPGRADE
    je      .framing
    cmp     r14d, WR_TRAILER
    jne     .value
    cmp     eax, HA_FIELD_TRAILER           ; never in a trailer section itself
    je      .framing
.value:
    ; The value: no CTL but HTAB, and no whitespace at either end (field-value's grammar).
    mov     rdi, [r12 + httpasm_field.value]
    mov     esi, [r12 + httpasm_field.value_length]
    test    esi, esi
    jz      .next                           ; an empty value is valid
    movzx   eax, byte [rdi]
    cmp     al, ' '
    je      .bad_value
    cmp     al, 9
    je      .bad_value
    movzx   eax, byte [rdi + rsi - 1]
    cmp     al, ' '
    je      .bad_value
    cmp     al, 9
    je      .bad_value
    HA_FIELD_VALUE_SCAN rdi, rsi, rax, rcx, ecx, rdx, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5
    cmp     rax, rsi
    jne     .bad_value
.next:
    add     r12, httpasm_field_size
    dec     r13d
    jmp     .field
.te:
    ; (M5's client, C5) TE travels only in a request, together with "Connection: TE" (RFC 9110 10.1.4), which the request writer
    ; adds (HTTP/2 and HTTP/3 have no such field and take this one value: RFC 9113 8.2.2, RFC 9114 4.2). "trailers" alone, its
    ; letters' case aside: bit 5 makes a letter small and makes no other octet that letter.
    cmp     r14d, WR_REQUEST
    jne     .framing
    cmp     dword [r12 + httpasm_field.value_length], 8
    jne     .framing
    mov     rax, [r12 + httpasm_field.value]
    mov     rax, [rax]
    mov     rcx, 0x2020202020202020
    or      rax, rcx
    mov     rcx, 'trailers'
    cmp     rax, rcx
    jne     .framing
    or      r15d, 4
    jmp     .next
.ok:
    xor     eax, eax
    mov     ecx, r15d
    and     ecx, 1                          ; Date
    mov     edx, r15d
    shr     edx, 1                          ; Alt-Svc, (C5) and TE above it
    jmp     .out
.bad_name:
    mov     eax, HTTPASM_ERROR_FIELD_NAME
    jmp     .out
.bad_value:
    mov     eax, HTTPASM_ERROR_FIELD_VALUE
    jmp     .out
.framing:
    mov     eax, HTTPASM_ERROR_FRAMING_FIELD
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; wr_fields: append "name: value" CRLF for each of fields[0..count).
;   In: rbx, r13 as wr_put; r14 = fields, r15d = count. Out: CF set when the output is full.
;   Clobbers rcx, rdx, rsi, rdi, r14, r15.
; -----------------------------------------------------------------------------
align 16
wr_fields:
.field:
    test    r15d, r15d
    jz      .done
    mov     rsi, [r14 + httpasm_field.name]
    mov     edx, [r14 + httpasm_field.name_length]
    call    wr_put
    jc      .full
    lea     rsi, [rel s_colon]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     rsi, [r14 + httpasm_field.value]
    mov     edx, [r14 + httpasm_field.value_length]
    call    wr_put
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    add     r14, httpasm_field_size
    dec     r15d
    jmp     .field
.done:
    clc
.full:
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_write_response(uint8_t *out, size_t cap, httpasm_response *response)
;   A response's head (status-line, the writer's framing fields, the caller's fields, CRLF)
;   into out[0..cap). response->flags is in and out: give HTTPASM_RESPONSE_LENGTH with
;   content_length when the body's length is known, and HTTPASM_RESPONSE_CLOSE when the
;   connection will close. The writer adds HTTPASM_RESPONSE_CHUNKED (send the body with
;   httpasm_h1_write_chunk and _last_chunk), HTTPASM_RESPONSE_NO_BODY (send nothing after the
;   head), or HTTPASM_RESPONSE_CLOSE (an HTTP/1.0 body of unknown length ends at the close).
;   A 1xx is an interim response: its status-line and the caller's fields only. (M4 step 7d) A
;   final response gets "Alt-Svc: " response->alt_svc when alt_svc_length is not 0 and the caller's
;   fields hold no Alt-Svc of their own (theirs stands: the server's HTTP/3 advertisement never
;   meets a handler's "clear" in one list).
;   Returns the head's length, 0 if cap is too small, or -HTTPASM_ERROR_STATUS /
;   _FIELD_NAME / _FIELD_VALUE (a caller's field, or (7d) the Alt-Svc value: a CTL, whitespace at
;   an end, or NULL with a length) / _FRAMING_FIELD / _CONTENT_LENGTH (a length past 2^63 - 1).
;   In: rdi, rsi, rdx. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global httpasm_h1_write_response:function (httpasm_h1_write_response.end - httpasm_h1_write_response)
align 16
httpasm_h1_write_response:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r12, rdi                        ; the output's start
    lea     r13, [rdi + rsi]                ; its end
    mov     r14, rdx                        ; the response
    mov     rbx, rdi                        ; the cursor
    movzx   eax, word [r14 + httpasm_response.status]
    cmp     eax, 100
    jb      .bad_status
    cmp     eax, 599
    ja      .bad_status
    cmp     eax, 200
    jae     .status_ok
    cmp     byte [r14 + httpasm_response.request_version], 11
    jb      .bad_status                     ; no 1xx to an HTTP/1.0 client (RFC9110-15.2-1)
.status_ok:
    mov     rdi, [r14 + httpasm_response.fields]
    mov     esi, [r14 + httpasm_response.field_count]
    mov     edx, WR_RESPONSE
    call    wr_check_fields
    test    eax, eax
    jnz     .refused
    mov     r15d, ecx                       ; bit 0: the caller sent its own Date
    lea     r15d, [r15 + rdx * 2]           ; (M4 step 7d) bit 1: its own Alt-Svc
    ; (M4 step 7d) The Alt-Svc value given, checked as any field value is (wr_check_fields' rule: no CTL but
    ; HTAB, no whitespace at either end) before anything is written, so a refusal leaves the output untouched;
    ; a length with no octets to read is refused alike. Checked even when the caller's own Alt-Svc will stand in
    ; its place: a bad input is refused whether or not this answer would have carried it.
    mov     esi, [r14 + httpasm_response.alt_svc_length]
    test    esi, esi
    jz      .alt_svc_checked
    mov     rdi, [r14 + httpasm_response.alt_svc]
    test    rdi, rdi
    jz      .bad_alt_svc
    movzx   eax, byte [rdi]
    cmp     al, ' '
    je      .bad_alt_svc
    cmp     al, 9
    je      .bad_alt_svc
    movzx   eax, byte [rdi + rsi - 1]
    cmp     al, ' '
    je      .bad_alt_svc
    cmp     al, 9
    je      .bad_alt_svc
    HA_FIELD_VALUE_SCAN rdi, rsi, rax, rcx, ecx, rdx, xmm0, xmm1, xmm2, xmm3, xmm4, xmm5
    cmp     rax, rsi
    jne     .bad_alt_svc
.alt_svc_checked:
    ; A length past 2^63 - 1 is refused: HttpAsm's own readers refuse one (lengths live in
    ; signed 64-bit offsets; RFC 9110 8.6 asks recipients to guard against such overflow), and
    ; a writer must never send what its library would refuse to read. tests/fuzz/h1_write found
    ; it writing one (2026-11-26).
    test    dword [r14 + httpasm_response.flags], HTTPASM_RESPONSE_LENGTH
    jz      .length_ok
    cmp     qword [r14 + httpasm_response.content_length], 0
    jl      .bad_length                     ; bit 63 set: 2^63 or more
.length_ok:

    ; The framing (ebp = the flags out).
    mov     ebp, [r14 + httpasm_response.flags]
    and     ebp, HTTPASM_RESPONSE_LENGTH | HTTPASM_RESPONSE_CLOSE
    movzx   eax, word [r14 + httpasm_response.status]
    movzx   ecx, byte [r14 + httpasm_response.request_method]
    ; 205 (Reset Content) carries no content (RFC9110-15.3.6-3): only a declared length of 0
    ; may go out with it; a body, or one of unknown length, is refused before anything is written.
    cmp     eax, 205
    jne     .not_reset_content
    test    ebp, HTTPASM_RESPONSE_LENGTH
    jz      .bad_status
    cmp     qword [r14 + httpasm_response.content_length], 0
    jne     .bad_status
.not_reset_content:
    cmp     eax, 200
    jb      .no_framing                     ; 1xx
    cmp     eax, 204
    je      .no_framing
    cmp     eax, 304
    je      .no_framing
    cmp     ecx, HTTPASM_METHOD_CONNECT
    jne     .not_tunnel
    cmp     eax, 300
    jb      .no_framing                     ; 2xx to CONNECT: a tunnel
.not_tunnel:
    cmp     ecx, HTTPASM_METHOD_HEAD
    je      .head
    test    ebp, HTTPASM_RESPONSE_LENGTH
    jnz     .framed
    cmp     byte [r14 + httpasm_response.request_version], 11
    jb      .until_close
    or      ebp, HTTPASM_RESPONSE_CHUNKED
    jmp     .framed
.until_close:
    or      ebp, HTTPASM_RESPONSE_CLOSE     ; HTTP/1.0: never Transfer-Encoding
    jmp     .framed
.head:
    or      ebp, HTTPASM_RESPONSE_NO_BODY   ; Content-Length stays if the caller gave it
    jmp     .framed
.no_framing:
    and     ebp, ~HTTPASM_RESPONSE_LENGTH
    or      ebp, HTTPASM_RESPONSE_NO_BODY
.framed:

    ; The status-line: the registered line, or "HTTP/1.1 NNN " with an empty reason.
    movzx   eax, word [r14 + httpasm_response.status]
    lea     rcx, [rel ha_status_line]
    mov     edx, [rcx + rax * 4 - 400]
    test    edx, edx
    jz      .unregistered
    mov     esi, edx
    shr     esi, 8
    and     edx, 0xFF
    lea     rcx, [rel ha_status_text]
    add     rsi, rcx
    call    wr_put
    jc      .full
    jmp     .status_done
.unregistered:
    lea     rsi, [rel s_http11]
    mov     edx, s_http11_len
    call    wr_put
    jc      .full
    movzx   eax, word [r14 + httpasm_response.status]
    call    wr_decimal
    jc      .full
    lea     rsi, [rel s_space_crlf]
    mov     edx, 3
    call    wr_put
    jc      .full
.status_done:
    cmp     word [r14 + httpasm_response.status], 200
    jb      .caller_fields                  ; an interim response: no framing, no Date

    test    r15d, 1                         ; (bit 0: the caller's own Date; bit 1 is Alt-Svc's, below)
    jnz     .no_date
    mov     rax, [r14 + httpasm_response.date]
    test    rax, rax
    jz      .no_date
    lea     rsi, [rel s_date]
    mov     edx, s_date_len
    call    wr_put
    jc      .full
    mov     rsi, [r14 + httpasm_response.date]
    mov     edx, 29                         ; IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    call    wr_put
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
.no_date:
    test    ebp, HTTPASM_RESPONSE_LENGTH
    jz      .no_length
    lea     rsi, [rel s_length]
    mov     edx, s_length_len
    call    wr_put
    jc      .full
    mov     rax, [r14 + httpasm_response.content_length]
    call    wr_decimal
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
.no_length:
    test    ebp, HTTPASM_RESPONSE_CHUNKED
    jz      .no_chunked
    lea     rsi, [rel s_chunked]
    mov     edx, s_chunked_len
    call    wr_put
    jc      .full
.no_chunked:
    test    ebp, HTTPASM_RESPONSE_CLOSE
    jz      .keep_alive
    lea     rsi, [rel s_close]
    mov     edx, s_close_len
    call    wr_put
    jc      .full
    jmp     .alt_svc
.keep_alive:
    cmp     byte [r14 + httpasm_response.request_version], 10
    jne     .alt_svc
    lea     rsi, [rel s_keep_alive]
    mov     edx, s_keep_alive_len
    call    wr_put
    jc      .full
.alt_svc:
    ; (M4 step 7d) The Alt-Svc value given (checked above), on a final response alone - an interim one went
    ; straight to its fields - unless the caller's fields carry their own (bit 1 of r15d): two in one list could
    ; mix the caller's "clear" with an alternative, which RFC 7838 3 makes an invalid reply.
    mov     edx, [r14 + httpasm_response.alt_svc_length]
    test    edx, edx
    jz      .caller_fields
    test    r15d, 2
    jnz     .caller_fields
    lea     rsi, [rel s_alt_svc]
    mov     edx, s_alt_svc_len
    call    wr_put
    jc      .full
    mov     rsi, [r14 + httpasm_response.alt_svc]
    mov     edx, [r14 + httpasm_response.alt_svc_length]
    call    wr_put
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full

.caller_fields:
    mov     rax, r14                        ; wr_fields walks r14/r15: keep the response
    mov     [rsp], rax
    mov     r14, [rax + httpasm_response.fields]
    mov     r15d, [rax + httpasm_response.field_count]
    call    wr_fields
    mov     r14, [rsp]
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     [r14 + httpasm_response.flags], ebp
    mov     rax, rbx
    sub     rax, r12
    jmp     .return
.full:
    xor     eax, eax
    jmp     .return
.bad_length:
    mov     eax, HTTPASM_ERROR_CONTENT_LENGTH
    jmp     .refused
.bad_alt_svc:
    mov     eax, HTTPASM_ERROR_FIELD_VALUE  ; (M4 step 7d) the Alt-Svc value given
    jmp     .refused
.bad_status:
    mov     eax, HTTPASM_ERROR_STATUS
.refused:
    neg     rax                             ; eax held the error: -error in rax
.return:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_write_request(uint8_t *out, size_t cap, const httpasm_request *request)
;   A request's head, from the client's description in an httpasm_request: method, target,
;   authority (Host's value, sent first; may be empty), fields and field_count, and flags:
;   HTTPASM_REQUEST_CONTENT_LENGTH with content_length, or HTTPASM_REQUEST_CHUNKED (not both);
;   HTTPASM_REQUEST_CLOSE adds Connection: close, (C5) a TE field its own option (Connection: TE, or
;   close, TE); HTTPASM_REQUEST_EXPECT_CONTINUE adds Expect,
;   but only to a request with content (chunked, or a Content-Length above 0): without content
;   the flag is ignored (RFC9110-10.1.1-11.1). (M5's client, C5) HTTPASM_REQUEST_ABSOLUTE writes a
;   target in origin-form or "*" as an http URI, the authority in it, which must then name a host;
;   a target in any other form stays as it is (an absolute one, CONNECT's). HTTPASM_REQUEST_RAW_TARGET lets a
;   target through that holds what no URI may (semantics/target.inc), as it is.
;   Always HTTP/1.1. Returns the head's length, 0 if cap is too small, or -HTTPASM_ERROR_METHOD
;   / _TARGET / _TARGET_FORM (a form the method does not take, as the parser refuses it) /
;   _AUTHORITY / _FIELD_NAME / _FIELD_VALUE / _FRAMING_FIELD / _CONTENT_LENGTH (a length past
;   2^63 - 1).
;   In: rdi, rsi, rdx. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global httpasm_h1_write_request:function (httpasm_h1_write_request.end - httpasm_h1_write_request)
align 16
httpasm_h1_write_request:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    mov     r14, rdx
    mov     rbx, rdi

    ; The method: a token.
    mov     rdi, [r14 + httpasm_request.method]
    mov     esi, [r14 + httpasm_request.method_length]
    test    esi, esi
    jz      .bad_method
    HA_TOKEN_SCAN rdi, rsi, rax, rcx, rdx
    cmp     rax, rsi
    jne     .bad_method
    ; The target: URI octets, whole percent-encodings, not empty; or what a parser took that was told to take more, where the
    ; caller says that it knows (HTTPASM_REQUEST_RAW_TARGET).
    mov     rdi, [r14 + httpasm_request.target]
    mov     esi, [r14 + httpasm_request.target_length]
    test    esi, esi
    jz      .bad_target
    lea     r8, [rel ha_char_class]
    lea     r9, [rel ha_hex_value]
    xor     r15d, r15d                      ; 1 once the target holds what no URI may
    xor     ecx, ecx
.target_octet:
    movzx   eax, byte [rdi + rcx]
    test    byte [r8 + rax], HA_CC_TARGET
    jz      .target_refused
    cmp     al, '%'
    jne     .target_next
    lea     edx, [ecx + 2]
    cmp     edx, esi
    jae     .target_raw                     ; the escape runs past the end
    movzx   eax, byte [rdi + rcx + 1]
    cmp     byte [r9 + rax], 0xFF
    je      .target_raw
    movzx   eax, byte [rdi + rcx + 2]
    cmp     byte [r9 + rax], 0xFF
    je      .target_raw
    add     ecx, 2
.target_next:
    inc     ecx
    cmp     ecx, esi
    jb      .target_octet
    ; The target's form must suit the method, by the rules the request parser applies (RFC 9112
    ; 3.2; h1/request.asm's .form_*): authority-form for CONNECT (the shared authority macros,
    ; semantics/authority.inc), "*" for OPTIONS only, origin-form ("/"), else an absolute-URI
    ; whose http(s) authority is not empty, has no userinfo and follows Host's grammar.
    ; tests/fuzz/h1_write found the writer sending "PO S HTTP/1.1", which no reader accepts
    ; (2026-11-26): a writer must not send what its library would refuse to read.
    mov     rdi, [r14 + httpasm_request.method]
    mov     esi, [r14 + httpasm_request.method_length]
    call    ha_method_lookup                ; eax = HTTPASM_METHOD_* (it clobbers only the flags)
    mov     rsi, [r14 + httpasm_request.target]
    mov     ecx, [r14 + httpasm_request.target_length]
    lea     r11, [rsi + rcx]                ; the target's end
    cmp     eax, HTTPASM_METHOD_CONNECT
    je      .form_authority
    movzx   edx, byte [rsi]
    cmp     dl, '/'
    je      .form_ok
    cmp     dl, '*'
    jne     .form_absolute
    cmp     ecx, 1
    jne     .bad_form                       ; "*" alone (RFC 9112 3.2.4)
    cmp     eax, HTTPASM_METHOD_OPTIONS
    jne     .bad_form
    jmp     .form_ok
.form_absolute:                             ; scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
    test    byte [r8 + rdx], HA_CC_ALPHA
    jz      .bad_form
    mov     edx, 1
.form_scheme:
    cmp     edx, ecx
    jae     .bad_form                       ; no ":"
    movzx   eax, byte [rsi + rdx]
    cmp     al, ':'
    je      .form_scheme_end
    inc     edx
    test    byte [r8 + rax], HA_CC_ALPHA | HA_CC_DIGIT
    jnz     .form_scheme
    cmp     al, '+'
    je      .form_scheme
    cmp     al, '-'
    je      .form_scheme
    cmp     al, '.'
    je      .form_scheme
    jmp     .bad_form
.form_scheme_end:                           ; edx = the scheme's length: http and https get more
    cmp     edx, 4
    je      .form_http
    cmp     edx, 5
    jne     .form_other
    movzx   eax, byte [rsi + 4]
    or      eax, 0x20
    cmp     eax, 's'
    jne     .form_other
.form_http:
    mov     eax, [rsi]
    or      eax, 0x20202020
    cmp     eax, 'http'
    jne     .form_other
    ; "//" authority: present, not empty, not starting with ":", no "@", Host's grammar.
    lea     eax, [edx + 3]
    cmp     eax, ecx
    ja      .bad_form                       ; no room for "//" and a host
    cmp     word [rsi + rdx + 1], '//'
    jne     .bad_form
    lea     r10, [rsi + rdx + 3]            ; the authority's start
    mov     rdi, r10
.form_authority_end:                        ; up to "/", "?" or the target's end
    cmp     rdi, r11
    jae     .form_authority_found
    cmp     byte [rdi], '/'
    je      .form_authority_found
    cmp     byte [rdi], '?'
    je      .form_authority_found
    cmp     byte [rdi], '@'
    je      .bad_form                       ; userinfo (RFC9110-4.2.4-4)
    inc     rdi
    jmp     .form_authority_end
.form_authority_found:
    cmp     rdi, r10
    je      .bad_form                       ; no host
    cmp     byte [r10], ':'
    je      .bad_form                       ; a port without a host
    mov     r11, rdi                        ; the authority's end
    HA_URI_HOST r10, r11, r8, r9, rax, eax, al, rdx, edx, .bad_form
    jmp     .form_ok
.form_authority:                            ; CONNECT: uri-host ":" port, a port of 1-65535
    mov     r10, rsi
    HA_URI_HOST r10, r11, r8, r9, rax, eax, al, rdx, edx, .bad_form
    HA_AUTHORITY_PORT rsi, r11, r10, eax, edx, r9d, .bad_form
    lea     r9, [rel ha_hex_value]          ; HA_AUTHORITY_PORT used r9 for its place value
.form_ok:
    ; The authority (Host's value): uri-host [ ":" port ] by Host's own grammar, the macro the
    ; request parser checks Host with (an empty value passes, as Host may be empty). The octet
    ; check this replaced let "[" or "%" pass where the parser refuses them.
    mov     r10, [r14 + httpasm_request.authority]
    mov     r11d, [r14 + httpasm_request.authority_length]
    add     r11, r10
    HA_URI_HOST r10, r11, r8, r9, rax, eax, al, rdx, edx, .bad_authority
.authority_ok:
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_ABSOLUTE
    jnz     .host_named
.host_checked:
    mov     eax, [r14 + httpasm_request.flags]
    and     eax, HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_CHUNKED
    cmp     eax, HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_CHUNKED
    je      .framing                        ; two framings
    ; A length past 2^63 - 1: refused, as httpasm_h1_write_response refuses one (no HttpAsm
    ; reader takes it).
    test    eax, HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .request_length_ok
    cmp     qword [r14 + httpasm_request.content_length], 0
    jl      .bad_length
.request_length_ok:
    mov     rdi, [r14 + httpasm_request.fields]
    mov     esi, [r14 + httpasm_request.field_count]
    mov     edx, WR_REQUEST
    call    wr_check_fields
    test    eax, eax
    jnz     .refused
    mov     r15d, edx                       ; (C5) bit 1: a TE among them, which needs a connection option

    ; method SP target " HTTP/1.1" CRLF "Host: " authority CRLF
    mov     rsi, [r14 + httpasm_request.method]
    mov     edx, [r14 + httpasm_request.method_length]
    call    wr_put
    jc      .full
    cmp     rbx, r13
    jae     .full
    mov     byte [rbx], ' '
    inc     rbx
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_ABSOLUTE
    jnz     .absolute
.put_target:
    mov     rsi, [r14 + httpasm_request.target]
    mov     edx, [r14 + httpasm_request.target_length]
    call    wr_put
    jc      .full
.target_put:
    lea     rsi, [rel s_request_tail]
    mov     edx, s_request_tail_len
    call    wr_put
    jc      .full
    lea     rsi, [rel s_host]
    mov     edx, s_host_len
    call    wr_put
    jc      .full
    mov     rsi, [r14 + httpasm_request.authority]
    mov     edx, [r14 + httpasm_request.authority_length]
    call    wr_put
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .request_no_length
    lea     rsi, [rel s_length]
    mov     edx, s_length_len
    call    wr_put
    jc      .full
    mov     rax, [r14 + httpasm_request.content_length]
    call    wr_decimal
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
.request_no_length:
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_CHUNKED
    jz      .request_no_chunked
    lea     rsi, [rel s_chunked]
    mov     edx, s_chunked_len
    call    wr_put
    jc      .full
.request_no_chunked:
    ; Connection, with what the request asks of it: the close, and (C5) the option that goes with a TE. Most ask for neither.
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    jnz     .request_close
    test    r15d, 2
    jz      .request_connected
    lea     rsi, [rel s_te]
    mov     edx, s_te_len
    jmp     .request_connection
.request_close:
    lea     rsi, [rel s_close]
    mov     edx, s_close_len
    test    r15d, 2
    jz      .request_connection
    lea     rsi, [rel s_close_te]
    mov     edx, s_close_te_len
.request_connection:
    call    wr_put
    jc      .full
.request_connected:
    ; Expect: 100-continue only ahead of content: a request with none must not carry it
    ; (RFC9110-10.1.1-11.1). The flag is dropped then, not refused: with no content there is
    ; nothing to wait for, so the request means the same without it.
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .request_fields
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_CHUNKED
    jnz     .request_expect                 ; chunked: content of a length not known yet
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .request_fields                 ; no framing: no content
    cmp     qword [r14 + httpasm_request.content_length], 0
    je      .request_fields                 ; Content-Length: 0: no content either
.request_expect:
    lea     rsi, [rel s_expect]
    mov     edx, s_expect_len
    call    wr_put
    jc      .full
.request_fields:
    mov     [rsp], r14
    mov     r15d, [r14 + httpasm_request.field_count]
    mov     r14, [r14 + httpasm_request.fields]
    call    wr_fields
    mov     r14, [rsp]
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     rax, rbx
    sub     rax, r12
    jmp     .return
.host_named:
    ; (M5's client, C5) HTTPASM_REQUEST_ABSOLUTE: an http URI names a host (RFC 9110 4.2.1), which Host
    ; alone need not. A target that stays as it is asks for nothing.
    mov     rax, [r14 + httpasm_request.target]
    movzx   eax, byte [rax]
    cmp     al, '/'
    je      .host_wanted
    cmp     al, '*'
    jne     .host_checked                   ; in absolute-form already, or CONNECT's
.host_wanted:
    cmp     dword [r14 + httpasm_request.authority_length], 0
    je      .bad_authority
    mov     rax, [r14 + httpasm_request.authority]
    cmp     byte [rax], ':'
    je      .bad_authority                  ; a port without a host
    jmp     .host_checked
.absolute:
    ; (M5's client, C5) "http://" and the authority before an origin-form target, and alone for "*": the
    ; last proxy of a chain makes "*" of an empty path again (RFC 9112 3.2.4).
    mov     rax, [r14 + httpasm_request.target]
    movzx   eax, byte [rax]
    cmp     al, '/'
    je      .absolute_uri
    cmp     al, '*'
    jne     .put_target
.absolute_uri:
    ; (No room for one of the two shows again behind them, at the version or at Host, which need more: these checks end the writing sooner.)
    lea     rsi, [rel s_http_uri]
    mov     edx, s_http_uri_len
    call    wr_put
    jc      .full
    mov     rsi, [r14 + httpasm_request.authority]
    mov     edx, [r14 + httpasm_request.authority_length]
    call    wr_put
    jc      .full
    mov     rax, [r14 + httpasm_request.target]
    cmp     byte [rax], '*'
    je      .target_put
    jmp     .put_target
.full:
    xor     eax, eax
    jmp     .return
.bad_method:
    mov     eax, HTTPASM_ERROR_METHOD
    jmp     .refused
.target_refused:                            ; what no URI may hold
    HA_RAW_TARGET_OCTET eax, .bad_target
.target_raw:                                ; (or a "%" that begins no escape)
    mov     r15d, 1
    test    dword [r14 + httpasm_request.flags], HTTPASM_REQUEST_RAW_TARGET
    jnz     .target_next
    jmp     .bad_target
.form_other:                                ; a URI of another scheme: nothing raw in it, as the parser has it (h1/request.asm's .other_scheme)
    test    r15d, r15d
    jz      .form_ok
.bad_target:
    mov     eax, HTTPASM_ERROR_TARGET
    jmp     .refused
.bad_authority:
    mov     eax, HTTPASM_ERROR_AUTHORITY
    jmp     .refused
.bad_length:
    mov     eax, HTTPASM_ERROR_CONTENT_LENGTH
    jmp     .refused
.bad_form:
    mov     eax, HTTPASM_ERROR_TARGET_FORM
    jmp     .refused
.framing:
    mov     eax, HTTPASM_ERROR_FRAMING_FIELD
.refused:
    neg     rax
.return:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_status_reason: a registered status code's reason phrase ("Bad Request"), taken from the
; generated status-lines (each "HTTP/1.1 NNN phrase" CRLF), for the one-line explanation the
; server's own refusals carry (RFC 9110 15.5, 15.6). Used by the driver, for both versions.
;   In: edi = the status (100-599; the caller checked). Out: rax = the phrase (read-only,
;   inside the table), edx = its length; edx = 0 for a code with no registered phrase (rax
;   then points at the table: valid, with nothing to read). Clobbers rcx and the flags.
; -----------------------------------------------------------------------------
global ha_status_reason:function hidden (ha_status_reason.end - ha_status_reason)
align 16
ha_status_reason:
    mov     ecx, edi                        ; zero-extended: the table's index below
    lea     rax, [rel ha_status_line]
    mov     edx, [rax + rcx * 4 - 400]      ; offset << 8 | the line's length, or 0
    lea     rax, [rel ha_status_text]
    test    edx, edx
    jz      .out                            ; unregistered: no phrase
    mov     ecx, edx
    shr     ecx, 8                          ; the line's offset
    and     edx, 0xFF
    sub     edx, 15                         ; "HTTP/1.1 NNN " (13) before, CRLF (2) after
    lea     rax, [rax + rcx + 13]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_write_chunk(uint8_t *out, size_t cap, const uint8_t *data, size_t len)
;   One chunk: chunk-size (lower-case hex) CRLF, the data, CRLF. len must be at least 1 (a chunk
;   of 0 octets is the last chunk: httpasm_h1_write_last_chunk). Returns the octets written, 0
;   if cap is too small, or -HTTPASM_ERROR_CHUNK for len 0. In: rdi, rsi, rdx, rcx.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global httpasm_h1_write_chunk:function (httpasm_h1_write_chunk.end - httpasm_h1_write_chunk)
align 16
httpasm_h1_write_chunk:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    test    rcx, rcx
    jz      .empty
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    mov     rbx, rdi
    mov     r14, rdx                        ; data
    mov     r15, rcx                        ; len
    mov     rax, rcx
    call    wr_hex
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     rsi, r14
    mov     rdx, r15
    call    wr_put
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     rax, rbx
    sub     rax, r12
    jmp     .out
.full:
    xor     eax, eax
    jmp     .out
.empty:
    mov     rax, -HTTPASM_ERROR_CHUNK
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_h1_write_last_chunk(uint8_t *out, size_t cap, const httpasm_field *trailers,
;                                     uint32_t count)
;   The end of a chunked body: "0" CRLF, the trailer fields, CRLF. Trailers may not carry
;   framing, routing or the fields the writer owns (RFC 9110 6.5.1); count may be 0.
;   Returns the octets written, 0 if cap is too small, or -HTTPASM_ERROR_FIELD_NAME /
;   _FIELD_VALUE / _FRAMING_FIELD. In: rdi, rsi, rdx, ecx. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global httpasm_h1_write_last_chunk:function (httpasm_h1_write_last_chunk.end - httpasm_h1_write_last_chunk)
align 16
httpasm_h1_write_last_chunk:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    mov     rbx, rdi
    mov     r14, rdx
    mov     r15d, ecx
    mov     rdi, rdx
    mov     esi, ecx
    mov     edx, WR_TRAILER
    call    wr_check_fields
    test    eax, eax
    jnz     .refused
    lea     rsi, [rel s_last_chunk]
    mov     edx, 3
    call    wr_put
    jc      .full
    call    wr_fields                       ; r14 = trailers, r15d = count
    jc      .full
    lea     rsi, [rel s_crlf]
    mov     edx, 2
    call    wr_put
    jc      .full
    mov     rax, rbx
    sub     rax, r12
    jmp     .out
.full:
    xor     eax, eax
    jmp     .out
.refused:
    neg     rax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
