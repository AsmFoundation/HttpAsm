; =============================================================================
; loan.asm - answers whose content is sent from where it lies (httpasm_exchange_respond_borrowed, 2026-12-30): the program lends it to
; the server, and done() says that it is the program's again.
;
; httpasm_exchange_respond copies an answer's content before it returns: inside a handler once, into the connection's output or the stream's
; block, and from another thread twice, into the posted answer and out of it. A client that reads slowly keeps its copy for as long as
; it reads. A loan (struc loan) stands in the place of the copy: where the content lies, how much of it is left, and whom to tell.
;
; Who reads a lent body, and until when:
;   - HTTP/1.1 in the clear: the kernel, in one sendmsg (io_uring: one SENDMSG) behind what is left of the output, which is the answer's head
;     as a rule. The loan hangs on its connection (conn.loan, C_LOAN) and is always the last thing that the connection has to send:
;     nothing is answered behind it before it has left (ha_conn_process stops as it does for back-pressure, and requests that were handed
;     over together wait in struc ahead). So no output ever has to be in two pieces around it.
;   - HTTP/1.1 over TLS: the seal, a record at a time as the socket takes them (tls.asm, tls_fill). It is over once its last record is
;     sealed, a buffer's length before it has left.
;   - HTTP/2: in the clear the kernel, in a sendmsg of DATA frames whose heads lie between pieces of it (h2.asm, ha_h2_loans_send); over TLS the
;     seal, in records of whole frames (ha_h2_loans_record). The loan hangs on its stream (h2stream.loan), the streams take turns, and it is over once its last frame has left
;     or is sealed.
;   - HTTP/3: the QUIC core, which reads it as it sends and again for what was lost, so it is over once the client has acknowledged all of
;     it (h3stream.loan).
; And it is over wherever its stream or its connection ends before that.
;
; Whom to tell, and when. Where a loan is over the worker is in the middle of something: a flush, the end of a stream or of a connection. done()
; is the program's and may do as it likes, answer other exchanges say. So the loan goes on a list of the worker's (ha_loan_over), and the
; program hears of it when the turn ends (ha_loans_tell), with nothing half done. The list needs no lock: what is over is found
; on the worker's own thread, or on the one that destroys the server once its workers are gone (server.asm's drain_queues).
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_respond_loan                      ; exchange.asm: httpasm_exchange_respond, r10 = the content's loan
extern ha_ahead_goes_on                     ; connection.asm: (rdi = conn) the answers of a pipeline behind one that was lent

section .text

; -----------------------------------------------------------------------------
; int httpasm_exchange_respond_borrowed(httpasm_exchange *exchange, uint16_t status, const httpasm_field *fields, uint32_t count,
;                                       const uint8_t *body, size_t length, void (*done)(void *context), void *context)
;   httpasm_exchange_respond (exchange.asm), the body not copied where that is worth more than it costs: it is read from the program's own
;   memory, which stays as it is until done(context) is called - or, without a function, until the uint32_t that context points to is 1.
;   Whoever answers hears of the end once for each call that returned 0, and never for one that did not.
;   What is copied all the same, or not sent at all, is the program's again before this returns: a body that a copy serves better (HA_LOAN_LEAST and its
;   sisters: by its length, by who answers and by where the copy goes); one that the answer does not have (HEAD, 1xx, 204, 304); one over hq-interop, a protocol for tests.
;   In: rdi, esi, rdx, ecx, r8, r9 as httpasm_exchange_respond's, [rsp + 8] = done, [rsp + 16] = context. Out: eax as that function's.
; -----------------------------------------------------------------------------
RB_EXCHANGE equ 0       ; the arguments, across the allocation
RB_FIELDS   equ 8
RB_BODY     equ 16
RB_LENGTH   equ 24
RB_STATUS   equ 32
RB_COUNT    equ 36
RB_FRAME    equ 48      ; one push + 48: aligned for the calls
RB_DONE     equ RB_FRAME + 16       ; the caller's 7th and 8th arguments, past the push and the return address
RB_CONTEXT  equ RB_FRAME + 24

global httpasm_exchange_respond_borrowed:function (httpasm_exchange_respond_borrowed.end - httpasm_exchange_respond_borrowed)
align 16
httpasm_exchange_respond_borrowed:
    push    rbx
    sub     rsp, RB_FRAME
    ; Is there a body to lend? (HTTPASM_LENGTH_UNKNOWN is a HEAD's, and the longest length there is: the method's test has it.)
    cmp     r9, HA_LOAN_LEAST_FAR
    jb      .copied
    movzx   eax, si                         ; a uint16_t: the register's upper bits are not the caller's promise
    cmp     eax, 200
    jb      .copied                         ; an interim answer has no content
    cmp     eax, 204
    je      .copied
    cmp     eax, 304
    je      .copied
    cmp     dword [rdi + exchange.kind], EK_QUIC
    je      .copied
    mov     rax, [rdi + exchange.request]
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    je      .copied
    cmp     dword [rdi + exchange.state], X_IN_HANDLER
    je      .here
    ; Another thread answers (or an upstream's done()). A short body is copied where the copy needs no block of its own, that is where it has room beside its request.
    cmp     r9, HA_LOAN_LEAST
    jae     .lent
    cmp     dword [rdi + exchange.kind], EK_TCP
    jne     .copied                         ; (HTTP/3's have no such room, and a loan there lasts until the client has all of it)
    mov     eax, [rdi + exchange.room_octets]
    lea     r10, [r9 + completion_size + HA_LOAN_HEAD]
    cmp     r10, rax
    jbe     .copied
.lent:
    mov     [rsp + RB_EXCHANGE], rdi
    mov     [rsp + RB_FIELDS], rdx
    mov     [rsp + RB_BODY], r8
    mov     [rsp + RB_LENGTH], r9
    mov     [rsp + RB_STATUS], esi
    mov     [rsp + RB_COUNT], ecx
    mov     edi, loan_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax                        ; the loan
    mov     r8, [rsp + RB_BODY]
    mov     r9, [rsp + RB_LENGTH]
    mov     [rbx + loan.body], r8
    mov     [rbx + loan.left], r9
    mov     rax, [rsp + RB_DONE]
    mov     rcx, [rsp + RB_CONTEXT]
    mov     [rbx + loan.done], rax
    mov     [rbx + loan.context], rcx
    mov     qword [rbx + loan.chain], 0
    mov     [rbx + loan.size], r9
    mov     dword [rbx + loan.ends], 1      ; (H2_FLAG_END_STREAM: a whole answer ends with its content)
    ; The message that a SENDMSG takes: no address, no control data, two parts, which ha_loan_message fills in each time.
    pxor    xmm0, xmm0
    movdqu  [rbx + loan.message], xmm0
    movdqu  [rbx + loan.message + 16], xmm0
    movdqu  [rbx + loan.message + 32], xmm0
    mov     qword [rbx + loan.message + 48], 0
    lea     rax, [rbx + loan.parts]
    mov     [rbx + loan.message + MSGHDR_IOV], rax
    mov     qword [rbx + loan.message + MSGHDR_IOVLEN], 2
    mov     rdi, [rsp + RB_EXCHANGE]
    mov     esi, [rsp + RB_STATUS]
    mov     rdx, [rsp + RB_FIELDS]
    mov     ecx, [rsp + RB_COUNT]
    mov     r10, rbx
    call    ha_respond_loan
    test    eax, eax
    jnz     .refused
    ; The answer has it now. It may be over already, on the worker's thread: nothing of it is read here any more.
.out:
    add     rsp, RB_FRAME
    pop     rbx
    ret
.refused:
    ; Nothing was sent, and the body never lent: the program knows by the return alone.
    mov     rdi, rbx
    mov     ebx, eax
    call    free wrt ..plt
    mov     eax, ebx
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
    jmp     .out
.here:
    ; The handler itself answers, on its worker. Over HTTP/1.1 that goes into the connection's output here and now, and a copy is the better thing for longer, above all in a pipeline
    ; (driver.inc: HA_LOAN_LEAST_HERE, HA_LOAN_PIPED).
    cmp     r9, HA_LOAN_LEAST
    jb      .copied
    cmp     qword [rdi + exchange.stream], 0
    jne     .lent                           ; (HTTP/2's, or HTTP/3's)
    cmp     r9, HA_LOAN_LEAST_HERE
    jb      .copied
    cmp     r9, HA_LOAN_PIPED
    jae     .lent
    mov     rax, [rdi + exchange.conn]
    mov     r10, [rax + conn.message_end]
    cmp     [rax + conn.rlen], r10
    jbe     .lent                           ; this request is the last thing that the client has said
.copied:
    call    httpasm_exchange_respond        ; (its arguments are where they were)
    test    eax, eax
    jnz     .out
    mov     rax, [rsp + RB_DONE]
    mov     rdi, [rsp + RB_CONTEXT]
    call    loan_tell
    xor     eax, eax
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_loan_made: a loan for a part of an answer (parts.asm), as httpasm_exchange_respond_borrowed makes its own. On any thread.
;   In: rdi = the content, rsi = its octets (not 0), rdx = done, or 0, rcx = its context. Out: rax = the loan, or 0: no memory. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_loan_made:function hidden (ha_loan_made.end - ha_loan_made)
align 16
ha_loan_made:
    push    rdi
    push    rsi
    push    rdx
    push    rcx
    sub     rsp, 8                          ; four pushes + 8: aligned for the call
    mov     edi, 1
    mov     esi, loan_size
    call    calloc wrt ..plt
    add     rsp, 8
    pop     rcx
    pop     rdx
    pop     rsi
    pop     rdi
    test    rax, rax
    jz      .out
    mov     [rax + loan.body], rdi
    mov     [rax + loan.left], rsi
    mov     [rax + loan.size], rsi
    mov     [rax + loan.done], rdx
    mov     [rax + loan.context], rcx
    lea     rdx, [rax + loan.parts]         ; (the message that a SENDMSG takes: the rest of it is 0)
    mov     [rax + loan.message + MSGHDR_IOV], rdx
    mov     qword [rax + loan.message + MSGHDR_IOVLEN], 2
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; loan_tell (ha_loan_tell to others): tells a program that a body is its own again.
;   In: rax = its function, or 0; rdi = the function's argument, or without one the uint32_t that becomes 1, or 0: nobody wants to know. The
;   store is the last thing that the server does with the loan, and x86 lets no later thread see it before what came before it.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_loan_tell:function hidden
align 16
ha_loan_tell:
loan_tell:
    test    rax, rax
    jz      .flag
    jmp     rax                             ; (a tail call)
.flag:
    test    rdi, rdi
    jz      .nobody
    mov     dword [rdi], 1
.nobody:
    ret

; -----------------------------------------------------------------------------
; ha_loan_over: nothing reads a lent body any more: its program is told of it at the turn's end. A leaf, for any place in the driver.
;   In: rdi = the loan, or 0: nothing; rsi = the worker of its connection. Clobbers rax alone.
; -----------------------------------------------------------------------------
global ha_loan_over:function hidden (ha_loan_over.end - ha_loan_over)
align 16
ha_loan_over:
    test    rdi, rdi
    jz      .none
    mov     rax, [rsi + worker.loans_over]
    mov     [rdi + loan.next], rax
    mov     [rsi + worker.loans_over], rdi
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_loans_tell: every program whose loan was over since the last time is told so, and the loans are freed. At a worker's turn's end and at its
;   own, and where a server is destroyed: nothing of the driver is half done then, whatever done() does.
;   In: rdi = worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_loans_tell:function hidden (ha_loans_tell.end - ha_loans_tell)
align 16
ha_loans_tell:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, [rdi + worker.loans_over]
    mov     qword [rdi + worker.loans_over], 0  ; taken whole
.next:
    test    rbx, rbx
    jz      .out
    mov     rdi, rbx
    mov     r12, [rbx + loan.done]
    mov     r13, [rbx + loan.context]
    mov     rbx, [rbx + loan.next]
    call    free wrt ..plt                  ; (before the program hears of it: done() may take long)
    mov     rax, r12
    mov     rdi, r13
    call    loan_tell
    jmp     .next
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; A loan on a TCP connection (HTTP/1.1): conn.loan, C_LOAN
; =============================================================================

; -----------------------------------------------------------------------------
; ha_loan_message: what one SENDMSG takes of a connection in the clear: what is left of its output and, behind it, what is left of its loan.
;   In: rbx = conn (C_LOAN, no TLS). Out: rsi = the struct msghdr, which lies in the loan: the kernel reads it as it is submitted. Clobbers rax,
;   rcx.
; -----------------------------------------------------------------------------
global ha_loan_message:function hidden (ha_loan_message.end - ha_loan_message)
align 16
ha_loan_message:
    mov     rsi, [rbx + conn.loan]
    mov     rcx, [rbx + conn.wsent]
    mov     rax, [rbx + conn.wbuf]          ; (without an output 0, and 0 octets of it)
    add     rax, rcx
    mov     [rsi + loan.parts], rax
    mov     rax, [rbx + conn.wlen]
    sub     rax, rcx
    mov     [rsi + loan.parts + 8], rax
    mov     rax, [rsi + loan.body]
    mov     [rsi + loan.parts + 16], rax
    mov     rax, [rsi + loan.left]
    mov     [rsi + loan.parts + 24], rax
    add     rsi, loan.message
    ret
.end:

; -----------------------------------------------------------------------------
; ha_loan_sent: a SENDMSG of a connection with a loan took so many octets: the output's first, then the body's. The output goes back to the worker
;   with its last octet, before the body has left: a client that reads a lent answer slowly holds no memory of the server's but its connection.
;   In: rbx = conn (C_LOAN, no TLS), rax = the octets. Out: eax = 1 when the loan is over (ha_loan_left: the answers of a pipeline behind it may be
;   in the output now, and another loan with them), 0 while a part of it waits. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_loan_sent:function hidden (ha_loan_sent.end - ha_loan_sent)
align 16
ha_loan_sent:
    mov     rcx, [rbx + conn.wlen]
    sub     rcx, [rbx + conn.wsent]
    cmp     rax, rcx
    jb      .output                         ; not even all of the output
    sub     rax, rcx
    mov     rdx, [rbx + conn.loan]
    add     [rdx + loan.body], rax
    sub     [rdx + loan.left], rax
    push    rdx                             ; (aligned for the calls)
    mov     rdi, rbx
    call    ha_output_give                  ; (nothing where it went back before)
    pop     rdx
    cmp     qword [rdx + loan.left], 0
    jne     .waits
    sub     rsp, 8
    mov     rdi, rbx
    call    ha_loan_left
    add     rsp, 8
    mov     eax, 1
    ret
.output:
    add     [rbx + conn.wsent], rax
.waits:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_loan_left: a connection's loan has left whole (over TLS: was sealed whole): it is over, and what waited behind it goes on: the answers to the
;   requests that a client had pipelined and that were handed over together, as far as they have come. (Requests that still lie in the input the
;   connection's drive goes on with, which stopped for the loan as it does for back-pressure.)
;   In: rdi = conn (C_LOAN). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_loan_left:function hidden (ha_loan_left.end - ha_loan_left)
align 16
ha_loan_left:
    push    rdi                             ; (aligned for the call)
    call    ha_loan_drop
    pop     rdi
    test    dword [rdi + conn.flags], C_PARTS
    jnz     ha_parts_go                     ; (a tail call) it was a part of an answer that goes on: with what came behind it, if anything did
    cmp     qword [rdi + conn.ahead], 0
    je      .out
    test    dword [rdi + conn.flags], C_CLOSE_AFTER
    jz      ha_ahead_goes_on                ; (a tail call; behind a closing answer none leaves)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_loan_drop: a connection has no loan any more: it closes, or can send nothing more.
;   In: rdi = conn (one without a loan just as well). Clobbers rax, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_loan_drop:function hidden (ha_loan_drop.end - ha_loan_drop)
align 16
ha_loan_drop:
    mov     rsi, [rdi + conn.worker]
    mov     rax, [rdi + conn.loan]
    mov     qword [rdi + conn.loan], 0
    and     dword [rdi + conn.flags], ~C_LOAN
    mov     rdi, rax
    jmp     ha_loan_over                    ; (a tail call; 0: nothing)
.end:
