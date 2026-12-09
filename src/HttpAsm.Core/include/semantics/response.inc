; =============================================================================
; semantics/response.inc - (M4 step 9) the response rules HTTP/2 and HTTP/3 share, as macros: a response's decoded
; field list (as httpasm_hpack_decode or httpasm_qpack_decode gives it) into the response view every version shares
; (httpasm_response_head, HTTP/1.1's own record), so a client of either version refuses what the other refuses. One
; source, assembled into each version's own object beside its request rules (h2/h2_request.asm: version 20;
; h3/h3_request.asm: version 30), whose helpers it calls - the name, value and pseudo-field checks a request's and a
; response's fields share are one text (semantics/request.inc's HA_REQUEST_RULES).
;
; Rules, by section of RFC 9113 and RFC 9114 (any failure makes the response malformed - RFC 9113 8.1.1: a stream error
; PROTOCOL_ERROR; RFC 9114 4.1.2: H3_MESSAGE_ERROR - which a client MUST NOT accept, RFC9114-4.1.2-5#2):
;   9113 8.2.1, 9114 4.2   a field name is a token (RFC 9110 5.1) without upper case; a value holds no CTL but HTAB and no
;                          whitespace at either end - the request's checks, the same code;
;   9113 8.2.2, 9114 4.2   no connection-specific field: Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding,
;                          Upgrade - and TE, whose one exception is a request's "trailers" (RFC 9113 8.2.2: "MAY be
;                          present in an HTTP/2 request"), so a response's TE is one too;
;   9113 8.3, 9114 4.3     pseudo-fields come first (RFC9113-8.3-4, RFC9114-4.3-4#1), once each (RFC9113-8.3-5), and
;                          only the response's one: :status - a request's :method, :scheme, :authority or :path "MUST NOT
;                          appear in responses" (RFC9113-8.3-3#1, RFC9114-4.3-3#1), and an undefined one is malformed
;                          (RFC9113-8.3-3#4, RFC9114-4.3-3#4);
;   9113 8.3.2, 9114 4.3.2 :status is present (RFC9113-8.3.2-1, RFC9114-4.3.2-1), in every response, an interim one too,
;                          and is a status code: three digits, 100 to 599 (RFC 9110 15: "values outside the range
;                          100..599 are invalid").
; Content-Length must be 1*DIGIT (repeated only with the same value); that it matches the DATA is the caller's check
; (RFC 9113 8.1.1, RFC 9114 4.1.2). Whether a status may carry a body is flagged (HTTPASM_RESPONSE_HEAD_NO_BODY for
; 1xx, 204 and 304: RFC 9110 6.4.1); a response to HEAD has none either, which only the caller knows.
; =============================================================================
%ifndef HTTPASM_SEMANTICS_RESPONSE_INC
%define HTTPASM_SEMANTICS_RESPONSE_INC

; Which pseudo-field was seen, and whether a regular field was (r14d in HA_RESPONSE_VIEW)
RS_STATUS       equ 0x01
RS_REGULAR      equ 0x10

; HA_RESPONSE_VIEW's stack frame
RS_PSEUDOS      equ 0       ; how many pseudo-fields lead the array
RS_COUNT        equ 8       ; the records given (field_count is the rest after the pseudo-fields)
RS_FRAME        equ 24      ; six pushes + 24: aligned for the calls

; -----------------------------------------------------------------------------
; HA_RESPONSE_RULES
;   Assembles the string HA_RESPONSE_VIEW compares a pseudo-field's name with. Each object that expands
;   HA_RESPONSE_VIEW expands this once, after HA_REQUEST_RULES (whose helpers - rq_name, rq_value, rq_name_is - the view
;   calls: local symbols, the object's own). Leaves the section .text.
; -----------------------------------------------------------------------------
%macro HA_RESPONSE_RULES 0
section .rodata
s_status:       db ":status"

section .text
%endmacro

; -----------------------------------------------------------------------------
; HA_RESPONSE_VIEW name, version
;   Assembles int name(httpasm_field *fields, uint32_t count, httpasm_response_head *head): checks a response's decoded
;   field list (this file's header says which rules) and fills head: status, version, flags (KEEP_ALIVE always: the
;   connection carries the next request; CONTENT_LENGTH with content_length; NO_BODY for 1xx, 204 and 304), and
;   fields/field_count: the regular fields, which follow the pseudo-field in the same array. reason, its length and
;   head_length stay 0 (HTTP/2 and HTTP/3 have no reason phrase; the head's octets are the caller's frames). Each
;   record's id is set again from its name (the caller's is not trusted).
;   Returns 0; or -HTTPASM_ERROR_* with head->error set, every one malformed: H2_PSEUDO (a pseudo-field after a regular
;   field, repeated, a request's, or undefined), H2_MISSING (no :status), STATUS (not three digits of 100 to 599),
;   H2_CONNECTION_FIELD, FIELD_NAME, FIELD_VALUE, CONTENT_LENGTH.
;   name     the function's global symbol (httpasm_h2_response, httpasm_h3_response).
;   version  20 (HTTP/2) or 30 (HTTP/3): the response's version - the rules are the same.
;   Needs HA_REQUEST_RULES and HA_RESPONSE_RULES expanded before it in the same object.
; -----------------------------------------------------------------------------
%macro HA_RESPONSE_VIEW 2
global %1:function (%{1}.end - %1)
align 16
%1:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RS_FRAME
    mov     rbx, rdx                        ; head
    mov     rbp, rdi                        ; the array
    mov     r12, rdi                        ; the record
    mov     r13d, esi                       ; records left
    mov     [rsp + RS_COUNT], rsi           ; (esi's write zero-extended rsi: the count)
    xor     r14d, r14d                      ; RS_* seen
    mov     qword [rsp + RS_PSEUDOS], 0
    pxor    xmm0, xmm0                      ; a clean head: every field starts at 0 or NULL (64 octets)
    movdqu  [rbx], xmm0
    movdqu  [rbx + 16], xmm0
    movdqu  [rbx + 32], xmm0
    movdqu  [rbx + 48], xmm0
    mov     byte [rbx + httpasm_response_head.version], %2
    mov     dword [rbx + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_KEEP_ALIVE

.field:
    test    r13d, r13d
    jz      .fields_done
    mov     rdi, [r12 + httpasm_field.name]
    mov     esi, [r12 + httpasm_field.name_length]
    test    esi, esi
    jz      .bad_name
    cmp     byte [rdi], ':'
    jne     .regular

    ; A pseudo-field: before every regular field, once, and the response's one.
    test    r14d, RS_REGULAR
    jnz     .bad_pseudo
    inc     qword [rsp + RS_PSEUDOS]
    mov     rdi, [r12 + httpasm_field.value]
    mov     esi, [r12 + httpasm_field.value_length]
    call    rq_value
    jnz     .bad_value
    lea     rdx, [rel s_status]
    mov     cl, 7
    call    rq_name_is
    jne     .bad_pseudo                     ; a request's four, :protocol, or not defined
    test    r14d, RS_STATUS
    jnz     .bad_pseudo
    or      r14d, RS_STATUS
    mov     word [r12 + httpasm_field.id], HA_FIELD_PSEUDO_STATUS
    ; Three digits, 100 to 599: the hundreds 1-5, then two digits (RFC 9110 15). A sign, a space or a fourth digit
    ; is no status code.
    cmp     dword [r12 + httpasm_field.value_length], 3
    jne     .bad_status
    mov     rsi, [r12 + httpasm_field.value]
    movzx   eax, byte [rsi]
    sub     eax, '1'
    cmp     eax, 4
    ja      .bad_status
    movzx   ecx, byte [rsi + 1]
    sub     ecx, '0'
    cmp     ecx, 9
    ja      .bad_status
    movzx   edx, byte [rsi + 2]
    sub     edx, '0'
    cmp     edx, 9
    ja      .bad_status
    inc     eax                             ; the hundreds' digit
    imul    eax, eax, 100
    imul    ecx, ecx, 10
    add     eax, ecx
    add     eax, edx
    mov     [rbx + httpasm_response_head.status], ax
    jmp     .next

.regular:
    or      r14d, RS_REGULAR
    call    rq_name                         ; rdi, rsi: the name
    jnz     .bad_name
    mov     rdi, [r12 + httpasm_field.name]
    mov     esi, [r12 + httpasm_field.name_length]
    call    ha_field_lookup
    mov     [r12 + httpasm_field.id], ax
    mov     r15d, eax
    mov     rdi, [r12 + httpasm_field.value]
    mov     esi, [r12 + httpasm_field.value_length]
    call    rq_value
    jnz     .bad_value
    cmp     r15d, HA_FIELD_CONNECTION       ; connection-specific: they mean nothing in HTTP/2 and HTTP/3, and a
    je      .connection_field               ; client's HTTP/1.1 hop would take them for its own
    cmp     r15d, HA_FIELD_KEEP_ALIVE
    je      .connection_field
    cmp     r15d, HA_FIELD_PROXY_CONNECTION
    je      .connection_field
    cmp     r15d, HA_FIELD_TRANSFER_ENCODING
    je      .connection_field
    cmp     r15d, HA_FIELD_UPGRADE
    je      .connection_field
    cmp     r15d, HA_FIELD_TE               ; (a request's "trailers" alone is TE's exception: none in a response)
    je      .connection_field
    cmp     r15d, HA_FIELD_CONTENT_LENGTH
    je      .content_length
    jmp     .next
.content_length:
    ; 1*DIGIT, at most 2^63 - 1; a repeat must carry the same value (the request's rule).
    mov     rsi, [r12 + httpasm_field.value]
    mov     ecx, [r12 + httpasm_field.value_length]
    test    ecx, ecx
    jz      .bad_length
    xor     eax, eax
    xor     edi, edi
.digit:
    movzx   edx, byte [rsi + rdi]
    sub     edx, '0'
    cmp     edx, 9
    ja      .bad_length
    mov     r8, 0x0CCCCCCCCCCCCCCC          ; past this, value * 10 + 9 can overflow 2^63 - 1
    cmp     rax, r8
    ja      .bad_length
    imul    rax, rax, 10
    add     rax, rdx
    js      .bad_length
    inc     edi
    cmp     edi, ecx
    jb      .digit
    test    dword [rbx + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jz      .length_set
    cmp     rax, [rbx + httpasm_response_head.content_length]
    jne     .bad_length
.length_set:
    mov     [rbx + httpasm_response_head.content_length], rax
    or      dword [rbx + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
.next:
    add     r12, httpasm_field_size
    dec     r13d
    jmp     .field

.fields_done:
    test    r14d, RS_STATUS
    jz      .missing                        ; RFC9113-8.3.2-1, RFC9114-4.3.2-1
    mov     rax, [rsp + RS_PSEUDOS]
    mov     rcx, [rsp + RS_COUNT]
    sub     ecx, eax
    mov     [rbx + httpasm_response_head.field_count], ecx
    shl     rax, 5                          ; httpasm_field_size: 32
    add     rax, rbp
    mov     [rbx + httpasm_response_head.fields], rax
    ; No body by its status: 1xx, 204, 304 (RFC 9110 6.4.1). HEAD's is the caller's to know.
    movzx   eax, word [rbx + httpasm_response_head.status]
    cmp     eax, 200
    jb      .no_body
    cmp     eax, 204
    je      .no_body
    cmp     eax, 304
    jne     .done
.no_body:
    or      dword [rbx + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_NO_BODY
.done:
    xor     eax, eax
    jmp     .out

.bad_name:
    mov     eax, HTTPASM_ERROR_FIELD_NAME
    jmp     .fail
.bad_value:
    mov     eax, HTTPASM_ERROR_FIELD_VALUE
    jmp     .fail
.bad_pseudo:
    mov     eax, HTTPASM_ERROR_H2_PSEUDO
    jmp     .fail
.missing:
    mov     eax, HTTPASM_ERROR_H2_MISSING
    jmp     .fail
.bad_status:
    mov     eax, HTTPASM_ERROR_STATUS
    jmp     .fail
.connection_field:
    mov     eax, HTTPASM_ERROR_H2_CONNECTION_FIELD
    jmp     .fail
.bad_length:
    mov     eax, HTTPASM_ERROR_CONTENT_LENGTH
.fail:
    mov     [rbx + httpasm_response_head.error], ax
    neg     eax
.out:
    add     rsp, RS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
%endmacro

%endif
