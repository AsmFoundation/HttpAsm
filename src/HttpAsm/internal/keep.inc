; =============================================================================
; internal/keep.inc - a decoded field section kept in its stream's own memory: HTTP/2's and (M4 step 7c) HTTP/3's
; one text, each engine expanding it over its own stream's layout (h2.asm: h2_keep_head, h2_keep_tail over
; h2stream; h3.asm: h3_keep_head, h3_keep_tail over h3stream).
;
; Why one text: a request's fields are decoded into the worker's scratch (worker.h2_fields, worker.h2_space), shared
; by every connection of the worker, so they must move into the stream's own block before any handler runs - and
; several cookie fields become one, joined with "; ", before a generic application sees them (RFC9113-8.2.3-4,
; RFC9114-4.2.1-2#2: the same rule in both versions). One text keeps both versions' rule the same by construction.
; The macros below are h2.asm's code as it stood before M4 step 7c, moved verbatim with the stream's offsets made
; parameters: HTTP/2's object code is unchanged by the move (the step's record in docs/DESIGN.md says how that was
; proven: each section's octets and the relocations compared before and after).
;
; Footgun: the macros expand whole functions (their names given), each with its own local labels (.rebase) - expand
; each once per file.
; =============================================================================
%ifndef HTTPASM_KEEP_INC
%define HTTPASM_KEEP_INC

; -----------------------------------------------------------------------------
; REBASE_REQUEST field: inside HA_KEEP_HEAD's function, the request's pointer at [r13 + field] moved by .rebase (a
; pointer into the scratch's strings goes to the same place in the copy; NULL and the static table's text stay).
;   Uses r13 (the request), and .rebase's registers. Clobbers rax, rdi.
; -----------------------------------------------------------------------------
%macro REBASE_REQUEST 1
    mov     rdi, [r13 + %1]
    test    rdi, rdi
    jz      %%skip
    call    .rebase
    mov     [r13 + %1], rdi
%%skip:
%endmacro

; -----------------------------------------------------------------------------
; REBASE_TAIL field: inside HA_KEEP_TAIL's function, the record's pointer at [rdx + field] moved: one into the
; scratch space goes to the same place in the tail block; one outside it (the static table's text) is kept. One
; unsigned comparison tells both sides apart: below the space the subtraction wraps past any space_used. It was two
; (jb, then jae), one branch per side, and which side the static table lies on depends only on where the library and
; the worker's heap happen to be mapped: no test can choose that, and the coverage gate must see the same branches run
; in every process (each address layout ran one and never the other).
;   Uses rbx (the output), rbp (the copy's strings), rdx (the record). Clobbers rax.
; -----------------------------------------------------------------------------
%macro REBASE_TAIL 1
    mov     rax, [rdx + %1]
    sub     rax, [rbx + httpasm_hpack_output.space]
    cmp     rax, [rbx + httpasm_hpack_output.space_used]
    jae     %%keep                          ; outside the space, on either side: kept
    add     rax, rbp
    mov     [rdx + %1], rax
%%keep:
%endmacro

; -----------------------------------------------------------------------------
; HA_KEEP_HEAD name, request, head[, exchange]: expands the function `name` - a decoded request head into its stream's own block:
; the records, then the strings that are not the static table's, every pointer moved with them (the request's method,
; target, authority, scheme and fields too). Several cookie fields become one, joined with "; " (RFC9113-8.2.3-4,
; RFC9114-4.2.1-2#2: a generic application sees one).
;   request: the stream's httpasm_request's offset in the stream; head: the offset of the stream's qword that takes
;   the block (malloc'd: its owner frees it with the stream). exchange, where it is given (HTTP/2): the stream's exchange's offset, from whose room
;   (exchange.room) the block comes if it fits, what is left of that being its answer's; the head slot is not written then, for there is nothing to free.
;   The function's contract - In: rdi = the httpasm_hpack_output (scratch), rsi = the stream (its request filled by
;   the version's request view, its fields pointing into the scratch). Out: eax = 0 or -ENOMEM (nothing kept: the
;   head slot untouched). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
%macro HA_KEEP_HEAD 3-4
K_COOKIES   equ 0       ; how many cookie fields
K_JOINED    equ 8       ; their values' octets joined, separators included
K_FRAME     equ 24

align 16
%1:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, K_FRAME
    mov     rbx, rdi                        ; the decoder's output
    mov     r12, rsi                        ; the stream
    ; Cookies among the regular fields.
    xor     eax, eax
    mov     [rsp + K_COOKIES], rax
    mov     [rsp + K_JOINED], rax
    mov     r13, [r12 + %2 + httpasm_request.fields]
    mov     ecx, [r12 + %2 + httpasm_request.field_count]
.count_cookie:
    test    ecx, ecx
    jz      .counted
    cmp     word [r13 + httpasm_field.id], HA_FIELD_COOKIE
    jne     .not_cookie
    inc     qword [rsp + K_COOKIES]
    mov     eax, [r13 + httpasm_field.value_length]
    add     [rsp + K_JOINED], rax
    add     qword [rsp + K_JOINED], 2       ; "; " (one too many: harmless room)
.not_cookie:
    add     r13, httpasm_field_size
    dec     ecx
    jmp     .count_cookie
.counted:
    ; One block: the records, the strings, and room for the joined cookie.
    mov     eax, [rbx + httpasm_hpack_output.count]
    shl     rax, 5
    mov     r14, rax                        ; the records' octets
    add     rax, [rbx + httpasm_hpack_output.space_used]
    add     rax, [rsp + K_JOINED]
%if %0 > 3
    lea     rdx, [rax + 15]
    and     rdx, -16                        ; (what is left begins as aligned as this did)
    mov     ecx, [r12 + %4 + exchange.room_octets]
    sub     rcx, rdx
    jb      .own_block                      ; the stream has less room than that
    mov     [r12 + %4 + exchange.room_octets], ecx
    mov     rax, [r12 + %4 + exchange.room]
    add     rdx, rax
    mov     [r12 + %4 + exchange.room], rdx
    jmp     .placed
.own_block:
%endif
    mov     rdi, rax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + %3], rax
.placed:
    mov     r15, rax                        ; the records go here
    lea     rbp, [rax + r14]                ; and the strings here
    mov     rdi, r15
    mov     rsi, [rbx + httpasm_hpack_output.fields]
    mov     rcx, r14
    rep     movsb
    mov     rdi, rbp
    mov     rsi, [rbx + httpasm_hpack_output.space]
    mov     rcx, [rbx + httpasm_hpack_output.space_used]
    rep     movsb
    ; Every pointer into the scratch moves by the same distance.
    mov     ecx, [rbx + httpasm_hpack_output.count]
    mov     rdx, r15
.rebase_field:
    test    ecx, ecx
    jz      .rebase_request
    mov     rdi, [rdx + httpasm_field.name]
    call    .rebase
    mov     [rdx + httpasm_field.name], rdi
    mov     rdi, [rdx + httpasm_field.value]
    call    .rebase
    mov     [rdx + httpasm_field.value], rdi
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .rebase_field
.rebase_request:
    lea     r13, [r12 + %2]
    REBASE_REQUEST httpasm_request.method
    REBASE_REQUEST httpasm_request.target
    REBASE_REQUEST httpasm_request.authority
    REBASE_REQUEST httpasm_request.scheme
    mov     rax, [r13 + httpasm_request.fields]
    sub     rax, [rbx + httpasm_hpack_output.fields]
    add     rax, r15
    mov     [r13 + httpasm_request.fields], rax

    ; Cookies: the first one's value becomes all of them, joined; the others leave the array.
    cmp     qword [rsp + K_COOKIES], 2
    jb      .done
    mov     rdi, rbp
    add     rdi, [rbx + httpasm_hpack_output.space_used]  ; the joined value goes here
    mov     r8, rdi                         ; its start
    xor     r9d, r9d                        ; the first cookie's record, once found
    mov     rsi, [r13 + httpasm_request.fields]
    mov     rdx, rsi                        ; where the next kept record goes
    mov     ecx, [r13 + httpasm_request.field_count]
.cookie:
    test    ecx, ecx
    jz      .cookies_joined
    cmp     word [rsi + httpasm_field.id], HA_FIELD_COOKIE
    je      .cookie_value
    ; Not a cookie: kept, moved down over the cookies removed.
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  [rdx], xmm0
    movdqu  [rdx + 16], xmm1
    add     rdx, httpasm_field_size
    jmp     .cookie_next
.cookie_value:
    test    r9, r9
    jnz     .separator
    mov     r9, rdx                         ; the first cookie keeps its place
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  [rdx], xmm0
    movdqu  [rdx + 16], xmm1
    add     rdx, httpasm_field_size
    jmp     .append
.separator:
    mov     word [rdi], 0x203B              ; "; "
    add     rdi, 2
.append:
    push    rsi
    push    rcx
    mov     rax, rsi
    mov     rsi, [rax + httpasm_field.value]
    mov     ecx, [rax + httpasm_field.value_length]
    rep     movsb
    pop     rcx
    pop     rsi
.cookie_next:
    add     rsi, httpasm_field_size
    dec     ecx
    jmp     .cookie
.cookies_joined:
    mov     [r9 + httpasm_field.value], r8
    mov     rax, rdi
    sub     rax, r8
    mov     [r9 + httpasm_field.value_length], eax
    mov     rax, rdx
    sub     rax, [r13 + httpasm_request.fields]
    shr     rax, 5
    mov     [r13 + httpasm_request.field_count], eax
.done:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, K_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .rebase: rdi = a pointer; if it points into the scratch's strings, the same place in the
; copy. Uses rbx (the output) and rbp (the copy's strings). Clobbers rax.
.rebase:
    ; Outside the scratch (the static table's text) the pointer stays; inside, it moves. One
    ; unsigned comparison for both sides, as REBASE_TAIL says why: below the space the
    ; subtraction wraps past any space_used, and which side the static table lies on is the
    ; address layout's (below the scratch in the .NET test host, above it in a C program whose
    ; heap sits under its libraries), not a test's.
    mov     rax, rdi
    sub     rax, [rbx + httpasm_hpack_output.space]
    cmp     rax, [rbx + httpasm_hpack_output.space_used]
    jae     .rebase_out
    lea     rdi, [rbp + rax]
.rebase_out:
    ret
%endmacro

; -----------------------------------------------------------------------------
; HA_KEEP_TAIL name, count, tail: expands the function `name` - decoded trailers into the stream's own block (as
; HA_KEEP_HEAD's, no cookies).
;   count: the offset of the stream's dword that takes the trailers' count; tail: the offset of its qword that takes
;   the block (malloc'd, at least one octet: an empty section still gets a block).
;   The function's contract - In: rdi = the httpasm_hpack_output, rsi = the stream. Out: eax = 0 or -ENOMEM.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
%macro HA_KEEP_TAIL 3
align 16
%1:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    mov     rbx, rdi
    mov     r12, rsi
    mov     eax, [rbx + httpasm_hpack_output.count]
    mov     [r12 + %2], eax
    shl     rax, 5
    mov     r14, rax
    lea     rdi, [rax + 1]                  ; at least one octet: an empty section still gets a block
    add     rdi, [rbx + httpasm_hpack_output.space_used]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + %3], rax
    mov     r13, rax
    lea     rbp, [rax + r14]
    mov     rdi, r13
    mov     rsi, [rbx + httpasm_hpack_output.fields]
    mov     rcx, r14
    rep     movsb
    mov     rdi, rbp
    mov     rsi, [rbx + httpasm_hpack_output.space]
    mov     rcx, [rbx + httpasm_hpack_output.space_used]
    rep     movsb
    mov     ecx, [r12 + %2]
    mov     rdx, r13
.field:
    test    ecx, ecx
    jz      .done
    REBASE_TAIL httpasm_field.name
    REBASE_TAIL httpasm_field.value
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .field
.done:
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

%endif
