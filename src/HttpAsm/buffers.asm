; =============================================================================
; buffers.asm - a worker's buffers: the memory that its server's connections read into and write from, lent to a
; connection while it holds something and back with the worker as soon as it does not.
;
; Why the worker's and not the connection's: a connection is idle nearly all of its life, and a worker is busy with one
; connection at a time, or with those that one turn has read from (server.asm's serve_read). Until 2026-12-27 each connection had
; an input, an output and its fields' records from its accept to its close (over TLS two buffers for the records as well), and
; whatever had grown for one large message stayed so: a kept-alive connection that had once carried 1 MiB held 1 MiB until it
; closed, beside every other one that had. Memory that belongs to a connection is paid for once a connection; memory that
; belongs to the worker, once for each connection that has octets waiting at the same moment. And the next connection gets the
; buffer that the last one used, whose lines are still in the caches, where its own would have left them since its last request.
;
; Who borrows what, and until when:
;   - the input (conn.rbuf), with the records of a head's fields in front of it (conn.fields): from the read that brings octets
;     until the last of them was taken - the message answered, HTTP/2's frames handled. A request whose handler deferred it
;     is still there, and a head of which a part came: both keep it;
;   - the output (conn.wbuf): from the first octet written until the last one was sent (ha_conn_flush);
;   - over TLS the records from the socket and those for it (tlsc.tin, tlsc.tout), by the same two rules (tls.asm), and the memory
;     of its handshake (tlsc.memory): from the accept until the client's Finished was read and our tickets left.
;
; The sizes are four times apart, from 16 KiB to 4 MiB, each with worker.buffer_extra octets more: a content of a round size and its
; head, or the frames around it, fit together, and one that outgrows its buffer is copied a few times at the most.
; Address space is what a too large buffer costs: only the pages that something was written to are memory. A content past the
; largest gets a buffer of its own from the allocator, which has it back when it was sent.
;
; What a worker keeps follows what it needs (ha_buffers_trim): each stack remembers the fewest buffers that it held within
; the last HA_BUFFER_REST_MS, which are the ones that nobody asked for, and gives so many back to the allocator. So a steady load
; allocates nothing, a burst's buffers are gone two looks later, and a worker that has none sleeps without a timer.
;
; HTTP/2's states (h2.asm, fold.asm) are lent in the same way, from a stack of their own: 21 KiB, from the preface until the connection was quiet
; for a second, and again from its next octets on. So are its streams' blocks, 2 KiB each, or 5 while the answers need that (HA_H2_STREAM_LARGE), from a request's HEADERS until its
; stream has closed and nobody owes it an answer.
;
; Footguns:
;   - A buffer comes as its last holder left it: another connection's octets are in it. Read nothing that was not written first, as with
;     malloc's. (No key comes here: the TLS engine's lie in its connection's own block, and the memory of its handshake is wiped before
;     it goes back. What was read or written in the clear - a request, its credentials, an answer - stays until something is written over
;     it, as it does in memory that was freed.)
;   - A checking allocator sees a buffer only when it is made and freed, so what is written past its end is found late, and what
;     is read after it was given back not at all: the tests hold the connections to the rules above instead.
;   - One thread: the worker's own while it runs, and the one that destroys the server when no worker does.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

section .text

; -----------------------------------------------------------------------------
; ha_buffer_take: a buffer of at least so many octets: the one given back last among those of the smallest class that has
;   them, or a new one of that class. For more octets than the largest class has: one of exactly so many, from the allocator.
;   In: rdi = worker, rsi = the octets needed (0: the first class will do). Out: rax = the buffer, or 0 without memory; rdx = its octets, which
;   ha_buffer_give must be told again: they say which class it is. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_buffer_take:function hidden (ha_buffer_take.end - ha_buffer_take)
align 16
ha_buffer_take:
    mov     r8, [rdi + worker.buffer_extra]
    lea     rdx, [r8 + HA_BUFFER_INITIAL]
    xor     ecx, ecx                        ; the first class
    cmp     rsi, rdx
    ja      .larger
.class:
    mov     rax, [rdi + worker.buffers + rcx*8]
    test    rax, rax
    jz      .make
    mov     r8, [rax]                       ; the one below it
    mov     [rdi + worker.buffers + rcx*8], r8
    mov     r8d, [rdi + worker.buffer_count + rcx*4]
    dec     r8d
    mov     [rdi + worker.buffer_count + rcx*4], r8d
    cmp     r8d, [rdi + worker.buffer_low + rcx*4]
    jae     .out
    mov     [rdi + worker.buffer_low + rcx*4], r8d  ; fewer than at any time since the last look
.out:
    ret
.larger:
    ; Class c holds 4^c times HA_BUFFER_INITIAL octets past the extra ones: c is half the bits that the last octet's index has above
    ; HA_BUFFER_INITIAL's 14, rounded up (an index of 14 or 15 bits: 1; of 16 or 17: 2).
    mov     rax, rsi
    sub     rax, r8
    dec     rax
    bsr     rcx, rax                        ; (HA_BUFFER_INITIAL at least: never 0)
    sub     ecx, 12
    shr     ecx, 1
    cmp     ecx, HA_BUFFER_CLASSES
    jae     .exact
    mov     r9d, ecx
    add     ecx, ecx
    mov     edx, HA_BUFFER_INITIAL
    shl     rdx, cl
    add     rdx, r8
    mov     ecx, r9d
    jmp     .class
.exact:
    mov     rdx, rsi
.make:
    push    rdx                             ; (aligned for the call)
    mov     rdi, rdx
    call    malloc wrt ..plt
    pop     rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_buffers_ready: sees to it that so many buffers of the first class lie on their stack for whoever comes next, and makes what is missing.
;   In: rdi = worker, esi = how many. Out: eax = 0; or -ENOMEM: there are fewer, and there is no memory for more. Clobbers every
;   caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_buffers_ready:function hidden (ha_buffers_ready.end - ha_buffers_ready)
align 16
ha_buffers_ready:
    cmp     [rdi + worker.buffer_count], esi
    jb      .short
    xor     eax, eax                        ; as nearly always
    ret
.short:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
.make:
    mov     rdi, [rbx + worker.buffer_extra]
    add     rdi, HA_BUFFER_INITIAL
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rdi, rbx
    mov     rsi, rax
    mov     rdx, [rbx + worker.buffer_extra]
    add     rdx, HA_BUFFER_INITIAL
    call    ha_buffer_give
    cmp     [rbx + worker.buffer_count], r12d
    jb      .make
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_buffer_give: a buffer back to the worker, on top of its class' stack; one that is larger than every class to the
;   allocator. The first buffer a worker keeps sets the time of its next look (worker.buffer_due).
;   In: rdi = worker, rsi = the buffer, rdx = its octets, as ha_buffer_take said them. Nothing may point into it any more: its first
;   qword is written here. Clobbers every caller-saved register (kept: rdi, for another).
; -----------------------------------------------------------------------------
global ha_buffer_give:function hidden (ha_buffer_give.end - ha_buffer_give)
align 16
ha_buffer_give:
    sub     rdx, [rdi + worker.buffer_extra]
    cmp     rdx, HA_BUFFER_INITIAL << (2 * (HA_BUFFER_CLASSES - 1))
    ja      .free
    bsr     rcx, rdx                        ; 14, 16, 18, ...
    sub     ecx, 14
    shr     ecx, 1
.stack:
    mov     rax, [rdi + worker.buffers + rcx*8]
    mov     [rsi], rax
    mov     [rdi + worker.buffers + rcx*8], rsi
    inc     dword [rdi + worker.buffer_count + rcx*4]
    cmp     qword [rdi + worker.buffer_due], 0
    jne     .out
    mov     rax, [rdi + worker.now_ms]
    add     rax, HA_BUFFER_REST_MS
    mov     [rdi + worker.buffer_due], rax
.out:
    ret
.free:
    push    rdi                             ; (aligned for the call)
    mov     rdi, rsi
    call    free wrt ..plt
    pop     rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_state_take: a block for an HTTP/2 connection's state (server.h2_state_octets), from the stack that has nothing else, or a new one.
;   In: rdi = worker. Out: rax = the block, whatever is in it (ha_h2_state_made), or 0 without memory. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_state_take:function hidden (ha_h2_state_take.end - ha_h2_state_take)
align 16
ha_h2_state_take:
    mov     ecx, HA_BUFFER_CLASSES
    mov     rdx, [rdi + worker.server]
    mov     edx, [rdx + server.h2_state_octets]
    jmp     ha_buffer_take.class            ; (a tail call into it)
.end:

; -----------------------------------------------------------------------------
; ha_h2_state_give: such a block back onto its stack. In: rdi = worker, rsi = the block, on no list any more. Clobbers rax, rcx (kept: rdi).
; -----------------------------------------------------------------------------
global ha_h2_state_give:function hidden (ha_h2_state_give.end - ha_h2_state_give)
align 16
ha_h2_state_give:
    mov     ecx, HA_BUFFER_CLASSES
    jmp     ha_buffer_give.stack            ; (a tail call into it)
.end:

; -----------------------------------------------------------------------------
; ha_h2_stream_take: a block for a client's HTTP/2 stream, from its size's own stack, or a new one: a small one, or a large one where one of the last answers needed it (HA_H2_LARGE_FOR).
;   In: rdi = worker. Out: rax = the block, whatever is in it (h2.asm's h2_new_stream), or 0 without memory; rdx = its octets. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_stream_take:function hidden (ha_h2_stream_take.end - ha_h2_stream_take)
align 16
ha_h2_stream_take:
    mov     ecx, HA_STREAM_STACK
    mov     edx, HA_H2_STREAM_OCTETS
    cmp     dword [rdi + worker.large_streams], 0
    je      ha_buffer_take.class            ; (a tail call into it)
    inc     ecx
    mov     edx, HA_H2_STREAM_LARGE
    jmp     ha_buffer_take.class            ; (as above)
.end:

; -----------------------------------------------------------------------------
; ha_h2_stream_give: such a block back onto its stack: whoever still has the exchange in it has another request's soon. In: rdi = worker, rsi = the block, edx = 1 for a large one, else 0.
;   Clobbers rax, rcx (kept: rdi).
; -----------------------------------------------------------------------------
global ha_h2_stream_give:function hidden (ha_h2_stream_give.end - ha_h2_stream_give)
align 16
ha_h2_stream_give:
    lea     ecx, [rdx + HA_STREAM_STACK]
    jmp     ha_buffer_give.stack            ; (a tail call into it)
.end:

; -----------------------------------------------------------------------------
; ha_buffers_trim: the worker's look at its buffers, once HA_BUFFER_REST_MS passed since the last: so many of each class go
;   back to the allocator as lay on its stack all that time (worker.buffer_low), their pages to the kernel. After HA_BUFFER_TRIM octets the
;   look goes on in the worker's next turn, which comes at once (worker.buffer_due is now, worker.buffer_look where it goes on): thousands of
;   buffers that a burst left would keep the worker from its connections for tens of milliseconds. The next look is set only while a stack has any
;   left, so an idle worker wakes twice for its last buffers and then no more.
;   In: rdi = worker (worker.buffer_due reached). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_buffers_trim:function hidden (ha_buffers_trim.end - ha_buffers_trim)
align 16
ha_buffers_trim:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r13d, HA_BUFFER_TRIM            ; the octets that may still go in this turn
    mov     r12d, [rbx + worker.buffer_look]    ; the class
.class:
    cmp     dword [rbx + worker.buffer_low + r12*4], 0
    je      .looked
    test    r13d, r13d
    jle     .later
    mov     rdi, [rbx + worker.buffers + r12*8]
    mov     rax, [rdi]
    mov     [rbx + worker.buffers + r12*8], rax
    dec     dword [rbx + worker.buffer_count + r12*4]
    dec     dword [rbx + worker.buffer_low + r12*4]
    ; Its octets: a class' and the extra ones, or a state's, or a stream's.
    mov     rsi, [rbx + worker.server]
    mov     esi, [rsi + server.h2_state_octets]
    cmp     r12d, HA_BUFFER_CLASSES
    je      .sized
    ja      .stream
    lea     ecx, [r12 + r12]
    mov     esi, HA_BUFFER_INITIAL
    shl     esi, cl
    add     rsi, [rbx + worker.buffer_extra]
.sized:
    sub     r13d, esi
    call    buffer_freed
    jmp     .class
.stream:
    mov     eax, HA_H2_STREAM_OCTETS
    mov     ecx, HA_H2_STREAM_LARGE
    cmp     r12d, HA_STREAM_STACK
    cmova   eax, ecx
    sub     r13d, eax
    call    free wrt ..plt                  ; (a page of its own is in one of four large ones, and in no small one: nothing that is worth a call of the kernel's)
    jmp     .class
.looked:
    mov     eax, [rbx + worker.buffer_count + r12*4]
    mov     [rbx + worker.buffer_low + r12*4], eax
    inc     r12d
    cmp     r12d, HA_BUFFER_STACKS
    jb      .class
    xor     r12d, r12d                      ; every class was looked at: the next look begins with the first
    xor     eax, eax
    xor     ecx, ecx
.left:
    or      eax, [rbx + worker.buffer_count + rcx*4]
    inc     ecx
    cmp     ecx, HA_BUFFER_STACKS
    jb      .left
    test    eax, eax
    jz      .due                            ; and there is none while there is nothing to look at
    mov     rax, [rbx + worker.now_ms]
    add     rax, HA_BUFFER_REST_MS
    jmp     .due
.later:
    mov     rax, [rbx + worker.now_ms]
.due:
    mov     [rbx + worker.buffer_due], rax
    mov     [rbx + worker.buffer_look], r12d
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; buffer_freed: a buffer to the allocator, and before that its pages to the kernel. free alone makes a process smaller only at the end of its
;   heap: one small block that lives on behind them keeps every buffer below it in the process, unused, and a server would keep the size of its
;   busiest moment for good. (Measured 2026-12-27: 400 HTTP/2 connections whose states had been folded and freed cost what they had cost
;   before.) The allocator's own notes lie before the buffer and, once it is free, in its first octets: that page stays, and the last one, which the
;   next block shares.
;   In: rdi = the buffer, rsi = its octets. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
buffer_freed:
    push    rdi
    lea     rax, [rdi + rsi]
    and     rax, -4096                      ; the end of its last whole page
    add     rdi, 64 + 4095
    and     rdi, -4096                      ; the first whole page behind the notes
    mov     rsi, rax
    sub     rsi, rdi                        ; (each is 21 KiB at the least: some pages always)
    mov     edx, MADV_DONTNEED
    mov     eax, SYS_madvise
    syscall                                 ; (refused, in a sandbox: then the process stays as large, no more)
    pop     rdi
    jmp     free wrt ..plt                  ; (a tail call)

; -----------------------------------------------------------------------------
; ha_buffers_free: every buffer that the worker keeps goes back to the allocator: as its thread ends, and once more when its server is
;   destroyed (a zombie freed after the worker's end gives its own back to the stacks). Those that connections hold are not among them.
;   Looks one after another do it: the first gives back what was not needed lately, the next one the rest, which nobody asked for in between.
;   In: rdi = worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_buffers_free:function hidden (ha_buffers_free.end - ha_buffers_free)
align 16
ha_buffers_free:
    push    rbx                             ; (aligned for the call)
    mov     rbx, rdi
.look:
    mov     rdi, rbx
    call    ha_buffers_trim
    cmp     qword [rbx + worker.buffer_due], 0
    jne     .look                           ; (0: every stack was looked at, and none has any)
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_input_borrow: a server's connection gets an input, if it has none: HA_BUFFER_INITIAL octets behind its fields' records in one
;   buffer; for HTTP/2, whose fields are decoded elsewhere, the whole of it, which has room for a frame of the largest size that is
;   allowed (16,393 octets) and need not grow for it.
;   In: rdi = conn (not an upstream's). Out: eax = 0, or -ENOMEM (it has none still). Clobbers every caller-saved register. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_input_borrow:function hidden (ha_input_borrow.end - ha_input_borrow)
align 16
ha_input_borrow:
    xor     eax, eax
    cmp     qword [rdi + conn.rcap], 0
    jne     .out
    push    rbx                             ; (aligned for the call)
    mov     rbx, rdi
    mov     rdi, [rbx + conn.worker]
    xor     esi, esi
    call    ha_buffer_take
    test    rax, rax
    jz      .no_memory
    cmp     dword [rbx + conn.proto], HA_PROTO_H2
    je      .whole
    mov     [rbx + conn.fields], rax
    lea     rax, [rax + rdx - HA_BUFFER_INITIAL]    ; past the records
    mov     edx, HA_BUFFER_INITIAL
.whole:
    mov     [rbx + conn.rbuf], rax
    mov     [rbx + conn.rcap], rdx
    xor     eax, eax
    pop     rbx
.out:
    ret
.no_memory:
    mov     eax, -ENOMEM
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_read_borrow: a server's connection gets what its socket's next octets go into, if it has none: its input, or over TLS the
;   records' buffer (ha_tls_borrow). One that only discards what comes (C_DRAINING) needs neither.
;   In: rdi = conn (not an upstream's). Out: eax = 0, or -ENOMEM. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_read_borrow:function hidden (ha_read_borrow.end - ha_read_borrow)
align 16
ha_read_borrow:
    cmp     qword [rdi + conn.tls], 0
    je      ha_input_borrow                 ; (tail calls: each keeps to this contract)
    jmp     ha_tls_borrow
.end:

; -----------------------------------------------------------------------------
; ha_input_give: a server's connection gives its input back: the buffer with its fields' records, and the input's own where it had grown
;   out of that one or was HTTP/2's. Whatever pointed into it - a request's method, target and fields - points nowhere now.
;   In: rdi = conn (not an upstream's, with an input). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_input_give:function hidden (ha_input_give.end - ha_input_give)
align 16
ha_input_give:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    mov     rdi, [rbx + conn.worker]
    mov     rsi, [rbx + conn.fields]
    test    rsi, rsi
    jz      .own
    mov     qword [rbx + conn.fields], 0
    mov     rdx, [rdi + worker.buffer_extra]
    add     rdx, HA_BUFFER_INITIAL
    call    ha_buffer_give                  ; (rdi kept)
    cmp     qword [rbx + conn.rcap], HA_BUFFER_INITIAL
    je      .given                          ; the input lay in it (no buffer of its own is so small)
.own:
    mov     rsi, [rbx + conn.rbuf]
    mov     rdx, [rbx + conn.rcap]
    call    ha_buffer_give
.given:
    xor     eax, eax
    mov     [rbx + conn.rbuf], rax
    mov     [rbx + conn.rcap], rax
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_output_give: a server's connection gives its output back, if it has one: everything in it was sent, or never will be.
;   In: rdi = conn (not an upstream's; io_uring's SEND is over, as wherever the output may move). Clobbers every caller-saved register. Keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_output_give:function hidden (ha_output_give.end - ha_output_give)
align 16
ha_output_give:
    mov     rdx, [rdi + conn.wcap]
    test    rdx, rdx
    jz      .out
    mov     rsi, [rdi + conn.wbuf]
    xor     eax, eax
    mov     [rdi + conn.wbuf], rax
    mov     [rdi + conn.wcap], rax
    mov     [rdi + conn.wlen], rax
    mov     [rdi + conn.wsent], rax
    mov     rdi, [rdi + conn.worker]
    jmp     ha_buffer_give                  ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_conn_rest: a server's connection was served for now: what it borrowed to read goes back, as far as nothing is in it. The last step of
;   whatever read for it or handled what it held (ha_conn_drive, and a read that brought nothing). A message that is not whole or not
;   answered yet lies in the input, so it stays with its request's pointers into it. The output goes back where its last octet left
;   (ha_conn_flush).
;   Nothing goes back while io_uring's RECV for the connection is not accounted for (U_RECV): the octets are in the buffer since the submission, and
;   only the completion says how many, so the connection looks as if nothing were in it. Who comes between the two is an upstream's
;   answer that drives its client's connection in the middle of a batch (upstream.asm, drive_client); the completion's own drive ends here again.
;   An HTTP/2 connection's state notes the time, by which the worker knows the quiet ones later (ha_h2_rest).
;   In: rdi = conn (not an upstream's; closed or a zombie just as well: its descriptor's end changes nothing here). Clobbers every caller-saved
;   register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_conn_rest:function hidden (ha_conn_rest.end - ha_conn_rest)
align 16
ha_conn_rest:
    test    dword [rdi + conn.uflags], U_RECV
    jnz     .out
    cmp     qword [rdi + conn.h2], 0
    je      ha_read_rest
    call    ha_h2_rest                      ; (keeps rdi)
    jmp     ha_read_rest                    ; (a tail call: it keeps to this contract)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_read_rest: ha_conn_rest's part for the buffers, for a connection whose turn is not over: what it borrowed to read goes back as far
;   as nothing is in it, and takes the next connection's answer while its lines are still in the caches (ha_conn_serve).
;   In: rdi = conn (not an upstream's, and no RECV of io_uring's out for it). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_read_rest:function hidden (ha_read_rest.end - ha_read_rest)
align 16
ha_read_rest:
    cmp     qword [rdi + conn.rlen], 0
    jne     .records
    cmp     qword [rdi + conn.rcap], 0
    je      .records
    push    rdi                             ; (aligned for the call)
    call    ha_input_give
    pop     rdi
.records:
    cmp     qword [rdi + conn.tls], 0
    jne     ha_tls_rest                     ; HTTPS: the records' as well (a tail call: it keeps to this contract)
.out:
    ret
.end:
