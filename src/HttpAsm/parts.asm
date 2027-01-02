; =============================================================================
; parts.asm - an answer that comes in parts (httpasm_exchange_part, _abort), and what a program waits for with an exchange (httpasm_exchange_watch).
; (2027-01-02)
;
; httpasm_exchange_respond has the whole answer in one call. A download that is made as it leaves, events that are told as they happen, a gRPC call whose messages go both ways: there the head goes before
; anybody knows the end. Such an answer begins with a part that has the head, goes on with parts of content, and ends with one that says so.
;
; Who does what:
;   - The thread that answers makes a part ready for the wire as far as it can alone. Over HTTP/1.1 that is all of it, each part of a content whose length nobody knows a chunk (RFC 9112 7.1). HTTP/2 and
;     HTTP/3 compress their heads with a state that is the connection's worker's alone, so they get copies of the fields, as with a whole answer. Then the part is posted as an answer is (struc completion,
;     .part not 0), and the worker's stack keeps the order in which that was.
;   - The worker puts it behind the parts before it. Over HTTP/1.1 into the connection's output, unless something that was lent is still on its way there (ha_parts_go); over HTTP/2 and HTTP/3 behind what waits at
;     its stream (h2.asm's ha_h2_part, h3.asm's ha_h3_part), as content that lies where it is until it leaves: a loan (loan.asm), of the program's memory or of the part's own block.
;   - Nobody else is held up. Between two parts the program has the request, so its client owes nothing, and the connection's other requests go on (over HTTP/1.1 there are none).
;
; How fast a program may go: httpasm_exchange_part returns how much of the answer has not left yet, and a program that has enough there waits until there is room (HTTPASM_EVENT_ROOM).
;
; Events. A program asks for one with httpasm_exchange_watch and hears of it once, with the word that it gave: from its ring, among the requests, or by its options' event function on the worker. An event says
; "look again" and nothing else. So one that comes late, or for nothing, does no harm, and nobody has to count them. Asking and raising are each a locked instruction followed by a look at what the
; other side wrote before its own, so one of the two always sees the other, as with a worker that goes to sleep (ha_notify_worker). They are told as the worker's turn ends (server.asm, flows_tell).
;
; What all this needs is a block of its own (struc xflow), made by the first who asks for any of it: a whole answer costs a pointer that is 0.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_loan_made                         ; loan.asm: (rdi = octets, rsi = how many, rdx = done, rcx = its context) -> rax = a loan, or 0
extern ha_loan_tell                         ; loan.asm: (rax = done, rdi = its context): the octets are the program's again
extern ha_h2_part                           ; h2.asm: (rdi = conn, rsi = the part, which is its own from there on)
extern ha_notify_worker                     ; server.asm: (rdi = worker, behind the post): rings it if it sleeps

EPIPE               equ 32                  ; httpasm_exchange_part: nobody is there any more to take it

section .rodata
s_hex:          db "0123456789abcdef"

section .text

; =============================================================================
; A flow: what an exchange has beside its request and a whole answer
; =============================================================================

; -----------------------------------------------------------------------------
; ha_flow_get: an exchange's flow, made where it has none. Two of the program's threads may come here at once, one that answers and one that wants to know when its client goes: one of them wins.
;   In: rdi = the exchange (the program's). Out: rax = its flow, or 0: no memory. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
ha_flow_get:
    mov     rax, [rdi + exchange.flow]
    test    rax, rax
    jnz     .out
    push    rdi                             ; (aligned for the call)
    mov     edi, 1
    mov     esi, xflow_size
    call    calloc wrt ..plt
    pop     rdi
    test    rax, rax
    jz      .out
    mov     rdx, rax
    xor     eax, eax
    lock cmpxchg [rdi + exchange.flow], rdx ; (and a full barrier: whoever looks at what the worker says of the exchange from here on does so behind it)
    jnz     .another
    mov     rax, rdx
.out:
    ret
.another:
    push    rax
    mov     rdi, rdx
    call    free wrt ..plt
    pop     rax
    ret

; -----------------------------------------------------------------------------
; ha_flow_over: an exchange is over, so nobody asks for its flow any more. An event of its may still be on the way: then whoever takes that one frees it (httpasm_ring_take, ha_deliver).
;   In: rdi = the flow, or 0: nothing. The parts that wait are gone already. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_flow_over:function hidden (ha_flow_over.end - ha_flow_over)
align 16
ha_flow_over:
    test    rdi, rdi
    jz      .out
    mov     eax, XS_OVER
    lock xadd [rdi + xflow.signals], eax    ; (the bit is clear: an exchange is over once)
    test    eax, XS_ENTRY
    jz      free wrt ..plt                  ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_flow_raise: something happened that a program may wait for: it is told, once, if it asked for it, as the turn ends (server.asm, flows_tell).
;   In: rdi = the connection's worker, on its thread, rsi = the flow, edx = the events (XS_ROOM, XS_GONE, XS_LEFT). Whatever they say was written before this, by a locked instruction. Clobbers every caller-saved
;   register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_flow_raise:function hidden (ha_flow_raise.end - ha_flow_raise)
align 16
ha_flow_raise:
    mov     eax, [rsi + xflow.signals]
.again:
    test    eax, edx
    jz      .out                            ; nobody waits for any of them, or has been told
    mov     ecx, edx
    not     ecx
    and     ecx, eax
    or      ecx, XS_ENTRY
    lock cmpxchg [rsi + xflow.signals], ecx
    jne     .again
    test    eax, XS_ENTRY
    jnz     .out                            ; one is on its way already, and says the same: look again
    mov     rax, [rdi + worker.flows]
    mov     [rsi + xflow.next], rax
    mov     [rdi + worker.flows], rsi
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_flow_told: an event has arrived with whoever tells the program of it: the taker of the ring, or the worker.
;   In: rdi = the flow. Out: eax = 1 and rdx = what the event says; or eax = 0: the program has said its last word on the exchange and waits for nothing any more; once that is over as well the flow is freed.
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_flow_told:function hidden (ha_flow_told.end - ha_flow_told)
align 16
ha_flow_told:
    push    qword [rdi + xflow.context]     ; (aligned for the call. Read first: behind the next instruction the flow may be gone)
    mov     eax, -XS_ENTRY
    lock xadd [rdi + xflow.signals], eax    ; (the bit is set, so this takes that one off and no other)
    test    eax, XS_OVER | XS_ENDED
    jnz     .nobodys
    pop     rdx
    mov     eax, 1
    ret
.nobodys:
    test    eax, XS_OVER
    jz      .kept                           ; (its worker has still to take the last word, and frees it then)
    call    free wrt ..plt
.kept:
    pop     rdx
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_exchange_gone: nothing more of an exchange's answer will reach its client: the connection closed, or the client wants no more of the stream. Its program hears of it if it asked, and so does whoever waits
; for room, which comes no more. The exchange stays the program's until it ends it.
;   In: rdi = the connection's worker, on its thread, rsi = the exchange (deferred, or answered in part). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_exchange_gone:function hidden (ha_exchange_gone.end - ha_exchange_gone)
align 16
ha_exchange_gone:
    lock or dword [rsi + exchange.client], HTTPASM_EVENT_GONE   ; (a full barrier, before the look at the flow: ha_flow_get has one behind its store)
    mov     rsi, [rsi + exchange.flow]
    mov     edx, XS_GONE | XS_ROOM | XS_LEFT
    test    rsi, rsi
    jnz     ha_flow_raise                   ; (a tail call)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_exchange_left: an exchange's client has ended its side of the connection: it asks for nothing more, and may be gone, or may still read its answer. Its program hears of it if it asked, once. What it gives goes
; on its way as ever.
;   In: rdi = the connection's worker, on its thread, rsi = the exchange (as for ha_exchange_gone). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_exchange_left:function hidden (ha_exchange_left.end - ha_exchange_left)
align 16
ha_exchange_left:
    test    dword [rsi + exchange.client], HTTPASM_EVENT_LEFT
    jnz     .out                            ; known (the worker alone writes it), and told to whoever had asked
    lock or dword [rsi + exchange.client], HTTPASM_EVENT_LEFT   ; (a full barrier, as in ha_exchange_gone)
    mov     rsi, [rsi + exchange.flow]
    mov     edx, XS_LEFT
    test    rsi, rsi
    jnz     ha_flow_raise                   ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_exchanges_gone: nobody will have the answers any more that the program still has to give on an HTTP/1.1 connection: it closed, or the answer that has just gone is its last. Parts of them that wait go nowhere,
; and whoever asked hears of it (ha_exchange_gone).
; ha_exchanges_left: the client of an HTTP/1.1 connection has ended its side while the program still works on what it asked for: whoever asked hears of that (ha_exchange_left).
;   In: rdi = conn (C_DEFERRED); ha_exchanges_gone: esi = 1: but for the one whose turn it is (struc ahead), else 0. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_exchanges_left:function hidden (ha_exchanges_left.end - ha_exchanges_left)
align 16
ha_exchanges_left:
    xor     esi, esi
    lea     rdx, [rel ha_exchange_left]
    jmp     exchanges_each                  ; (a tail call)
.end:

global ha_exchanges_gone:function hidden (ha_exchanges_gone.end - ha_exchanges_gone)
align 16
ha_exchanges_gone:
    lea     rdx, [rel .one]
    jmp     exchanges_each                  ; (a tail call)
; .one: one of them: what waits of its answer goes, and then it is as ha_exchange_gone.
.one:
    push    rdi
    push    rsi
    sub     rsp, 8                          ; two pushes + 8: aligned for the call
    xchg    rdi, rsi
    call    ha_parts_drop
    add     rsp, 8
    pop     rsi
    pop     rdi
    jmp     ha_exchange_gone                ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; exchanges_each: goes through the exchanges that the program still has of an HTTP/1.1 connection.
;   In: rdi = conn (C_DEFERRED), esi = 1: but for the one whose turn it is (struc ahead), else 0, rdx = what each is given to (rdi = the worker, rsi = the exchange; it may clobber every caller-saved register).
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
exchanges_each:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r14, rdx
    mov     r12, [rdi + conn.worker]
    mov     r13, [rdi + conn.ahead]
    lea     rbx, [rdi + conn.exchange]
    test    r13, r13
    jz      .exchange                       ; it is the only one
    mov     rbx, [r13 + ahead.turn]
    test    esi, esi
    jnz     .next
.exchange:
    mov     rdi, r12
    mov     rsi, rbx
    call    r14
    test    r13, r13
    jz      .out
.next:
    mov     rax, [rbx + exchange.conn]
    lea     rcx, [rax + conn.exchange]
    mov     rax, [r13 + ahead.first]        ; the connection's own is the first of them, and no aheadreq
    cmp     rbx, rcx
    je      .behind
    mov     rax, [rbx + aheadreq.next]
.behind:
    mov     rbx, rax
    test    rbx, rbx
    jnz     .exchange
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; uint32_t httpasm_exchange_watch(httpasm_exchange *exchange, uint32_t events, size_t room, void *context)
;   Asks to be told of some events, each once (httpasm.h). What is so already is returned and not waited for. Then a word may still come, for the worker may have seen the question before this looked: the
;   program looks again for nothing. With no event it only says whether the client is there, and needs neither a flow nor anybody to tell.
;   In: rdi = the exchange, esi = HTTPASM_EVENT_*, rdx = how many octets may wait at the most for ROOM, rcx = what the event says. Out: eax = those that are so already; HTTPASM_EVENT_FAILED: no
;   memory, a wrong argument, hq-interop, or a server with a handler and no event function, which could tell nobody: then nobody waits for anything.
; -----------------------------------------------------------------------------
global httpasm_exchange_watch:function (httpasm_exchange_watch.end - httpasm_exchange_watch)
align 16
httpasm_exchange_watch:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the call
    mov     eax, HTTPASM_EVENT_FAILED
    test    rdi, rdi
    jz      .out
    test    esi, ~HTTPASM_EVENTS
    jnz     .out
    cmp     dword [rdi + exchange.kind], EK_QUIC
    je      .out                            ; (HTTP/0.9's answers are whole, and what would be told of its clients nobody looks for)
    test    esi, esi
    jz      .client
    mov     rbx, rdi
    mov     r12d, esi
    mov     r13, rdx
    mov     r14, rcx
    mov     rcx, [rbx + exchange.conn]
    lea     rdx, [rcx + qconn.worker]
    lea     rcx, [rcx + conn.worker]
    cmp     dword [rbx + exchange.kind], EK_TCP
    cmovne  rcx, rdx
    mov     rcx, [rcx]
    mov     rcx, [rcx + worker.server]
    cmp     qword [rcx + server.handler], 0
    je      .heard                          ; the ring gives events itself
    cmp     qword [rcx + server.event], 0
    je      .out
.heard:
    call    ha_flow_get
    mov     r15, rax
    mov     eax, HTTPASM_EVENT_FAILED
    test    r15, r15
    jz      .out
    ; What the event needs first, then the question, then the look at how things stand.
    mov     [r15 + xflow.context], r14
    test    r12d, HTTPASM_EVENT_ROOM
    jz      .ask
    mov     [r15 + xflow.room], r13
.ask:
    lock or [r15 + xflow.signals], r12d
    mov     eax, [rbx + exchange.client]    ; GONE, LEFT
    test    eax, HTTPASM_EVENT_GONE
    jz      .room
    mov     eax, HTTPASM_EVENTS             ; (nothing waits for a client who is not there, and none that is gone has anything to ask)
    jmp     .so
.room:
    mov     rcx, [r15 + xflow.posted]
    sub     rcx, [r15 + xflow.left]
    cmp     rcx, [r15 + xflow.room]
    ja      .so
    or      eax, HTTPASM_EVENT_ROOM
.so:
    and     eax, r12d
    jz      .out
    mov     ecx, eax
    not     ecx
    lock and [r15 + xflow.signals], ecx     ; told here
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
; .client: nobody is to be told of anything: is the client there?
.client:
    mov     eax, [rdi + exchange.client]    ; GONE, LEFT
    test    eax, HTTPASM_EVENT_GONE
    jz      .out
    or      eax, HTTPASM_EVENT_LEFT         ; (none that is gone has anything to ask)
    jmp     .out
.end:

; =============================================================================
; The program's side: a part is made ready and posted
; =============================================================================

; -----------------------------------------------------------------------------
; int64_t httpasm_exchange_part(httpasm_exchange *exchange, const httpasm_answer_part *part)
;   One part of an answer (httpasm.h says what a part may be). Checked, made ready and posted on the calling thread; nothing of it is posted unless all of it is.
;   Out: rax = the octets of the answer that have not left yet, this part's among them; or -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*): a status, a field or a length that no answer may have;
;   -EMSGSIZE: more content than the head has said, or less at the end; -EPIPE: nobody is there any more to take it (an end is taken all the same); -EINVAL: no part at this moment, or not as the
;   header says; -ENOMEM. After any of these the exchange is as it was.
; -----------------------------------------------------------------------------
PT_RESPONSE equ 0                                   ; HTTP/1.1: what the head's writer is told (httpasm_response)
PT_DATE     equ httpasm_response_size               ; and the Date (32 octets)
PT_ROOM     equ PT_DATE + 32                        ; the room for the head that is tried
PT_LOAN     equ PT_ROOM + 8                         ; the content's loan, or 0: it is copied
PT_COPIED   equ PT_LOAN + 8                         ; how many octets of content are copied
PT_TO_COME  equ PT_COPIED + 8                       ; what the content still lacks behind this part, or -1
PT_FRAME    equ PT_TO_COME + 16                     ; six pushes and this: aligned for the calls
    times -((PT_FRAME & 15) != 8) db 0
PT_FRAMING  equ 32                                  ; HTTP/1.1: what frames a part at the most: a line's end that is owed (2), a chunk's size and its line's end (16 + 2), its own line's end (2), the last
                                                    ; chunk (5)
PT_DATA     equ 16                                  ; HTTP/2 and HTTP/3: room in front of the content, for the head of HTTP/3's DATA frame (9 octets)

global httpasm_exchange_part:function (httpasm_exchange_part.end - httpasm_exchange_part)
align 16
httpasm_exchange_part:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PT_FRAME
    mov     rbx, rdi                        ; the exchange
    mov     r12, rsi                        ; the part
    test    rdi, rdi
    jz      .invalid
    test    rsi, rsi
    jz      .invalid
    cmp     dword [rbx + exchange.kind], EK_QUIC
    je      .invalid                        ; (HTTP/0.9 has no head that could go before the rest)
    mov     r15d, [r12 + httpasm_answer_part.flags]
    test    r15d, ~HTTPASM_PART_FLAGS
    jnz     .invalid
    cmp     word [r12 + httpasm_answer_part.reserved], 0
    jne     .invalid
    mov     rbp, [r12 + httpasm_answer_part.size]
    test    rbp, rbp
    js      .invalid
    jz      .content_there
    cmp     qword [r12 + httpasm_answer_part.octets], 0
    je      .invalid
.content_there:
    test    r15d, HTTPASM_PART_BEGIN
    jnz     .begin
    cmp     dword [rbx + exchange.state], X_ANSWERING
    jne     .invalid                        ; never begun, or ended
    mov     r13, [rbx + exchange.flow]      ; (there since the beginning)
    test    dword [rbx + exchange.client], HTTPASM_EVENT_GONE
    jnz     .nobody
    jmp     .count

.begin:
    cmp     dword [rbx + exchange.state], X_DEFERRED
    jne     .invalid
    ; The head. What httpasm_exchange_respond refuses is refused here as well, by the same numbers. Whether its content is sent at all says the method, or the status (RFC 9110 6.4.1, 9.3.2).
    movzx   eax, word [r12 + httpasm_answer_part.status]
    lea     ecx, [rax - 200]
    cmp     ecx, 400
    jae     .bad_status
    mov     rcx, [rbx + exchange.request]
    movzx   ecx, word [rcx + httpasm_request.method_id]
    cmp     ecx, HTTPASM_METHOD_CONNECT
    jne     .no_tunnel
    cmp     eax, 300
    jb      .bad_status
.no_tunnel:
    cmp     eax, 205
    jne     .not_reset
    ; A 205 has no content, and says so (RFC 9110 15.3.6): nobody may be unsure of it, and a HEAD's answer says what a GET's would.
    mov     rdx, [r12 + httpasm_answer_part.length]
    or      rdx, rbp
    jnz     .bad_status
.not_reset:
    mov     r14d, XF_NO_CONTENT
    cmp     ecx, HTTPASM_METHOD_HEAD
    je      .kind_known
    cmp     eax, 204
    je      .kind_known
    cmp     eax, 304
    je      .kind_known
    xor     r14d, r14d
.kind_known:
    mov     rdi, rbx
    call    ha_flow_get
    test    rax, rax
    jz      .no_memory_yet
    mov     r13, rax
    mov     eax, X_DEFERRED                 ; (two calls cannot both begin it)
    mov     ecx, X_ANSWERING
    lock cmpxchg [rbx + exchange.state], ecx
    jnz     .invalid
    mov     [r13 + xflow.flags], r14d
    ; How long it is: as the head says, or as it has to be where it ends with the part that begins it.
    mov     rax, [r12 + httpasm_answer_part.length]
    test    r15d, HTTPASM_PART_END
    jz      .length_known
    cmp     rax, HTTPASM_LENGTH_UNKNOWN
    jne     .length_known
    test    r14d, r14d
    jnz     .length_known                   ; (but of what a HEAD's GET would bring this part says nothing)
    mov     rax, rbp
.length_known:
    cmp     rax, HTTPASM_LENGTH_UNKNOWN
    je      .length_taken
    test    rax, rax
    js      .bad_length
.length_taken:
    mov     [r13 + xflow.to_come], rax

.count:
    ; What the content lacks still. A client that was told a length waits for just that many octets, and takes what is more for the next answer.
    test    dword [r13 + xflow.flags], XF_NO_CONTENT
    jnz     .not_sent
    mov     rax, [r13 + xflow.to_come]
    cmp     rax, HTTPASM_LENGTH_UNKNOWN
    je      .counted
    sub     rax, rbp
    jb      .wrong_length
    test    r15d, HTTPASM_PART_END
    jz      .counted
    test    rax, rax
    jnz     .wrong_length
.counted:
    mov     [rsp + PT_TO_COME], rax
    mov     qword [rsp + PT_LOAN], 0
    mov     [rsp + PT_COPIED], rbp
    test    r15d, HTTPASM_PART_LENT
    jz      .ready
    cmp     rbp, HA_LOAN_LEAST
    jb      .ready                          ; (a copy is the cheaper thing)
    cmp     qword [rbx + exchange.stream], 0
    jne     .lend
    ; HTTP/1.1: lent content is always the last thing that the connection has to send. A chunk's line end therefore goes with the next part (XF_OWED); behind the last one there is none.
    test    r15d, HTTPASM_PART_END
    jz      .lend
    test    dword [r13 + xflow.flags], XF_CHUNKED
    jnz     .ready
.lend:
    mov     rdi, [r12 + httpasm_answer_part.octets]
    mov     rsi, rbp
    mov     rdx, [r12 + httpasm_answer_part.done]
    mov     rcx, [r12 + httpasm_answer_part.context]
    call    ha_loan_made
    test    rax, rax
    jz      .no_memory
    mov     [rsp + PT_LOAN], rax
    mov     qword [rsp + PT_COPIED], 0
.ready:
    test    r15d, HTTPASM_PART_BEGIN | HTTPASM_PART_END
    jnz     .something
    test    rbp, rbp
    jz      .waiting                        ; no content, and no word: there is nothing to post
.something:
    cmp     qword [rbx + exchange.stream], 0
    jne     .copies

    ; --- HTTP/1.1: ready for the wire.
    test    r15d, HTTPASM_PART_BEGIN
    jnz     .head
    ; Without a head its size is known. An end that brings nothing has room in the flow: it never fails for want of memory.
    lea     rax, [r13 + xflow.final]
    mov     ecx, 1
    test    rbp, rbp
    jz      .block
    mov     rdi, [rsp + PT_COPIED]
    add     rdi, completion_size + PT_FRAMING
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    xor     ecx, ecx
.block:
    mov     r14, rax
    mov     [r14 + completion.lent], ecx
    lea     rdi, [r14 + completion_size]
    jmp     .framed

.head:
    lea     rdi, [rsp + PT_DATE]
    mov     rsi, [rbx + exchange.conn]
    mov     rsi, [rsi + conn.worker]
    call    ha_date_now
    lea     rax, [rsp + PT_DATE]
    mov     [rsp + PT_RESPONSE + httpasm_response.date], rax
    mov     rax, [r12 + httpasm_answer_part.fields]
    mov     [rsp + PT_RESPONSE + httpasm_response.fields], rax
    mov     eax, [r12 + httpasm_answer_part.field_count]
    mov     [rsp + PT_RESPONSE + httpasm_response.field_count], eax
    mov     ax, [r12 + httpasm_answer_part.status]
    mov     [rsp + PT_RESPONSE + httpasm_response.status], ax
    mov     rdx, [r13 + xflow.to_come]      ; (all of it still)
    mov     [rsp + PT_RESPONSE + httpasm_response.content_length], rdx
    mov     rcx, [rbx + exchange.request]
    mov     al, [rcx + httpasm_request.version]
    mov     [rsp + PT_RESPONSE + httpasm_response.request_version], al
    mov     ax, [rcx + httpasm_request.method_id]
    mov     [rsp + PT_RESPONSE + httpasm_response.request_method], al
    xor     eax, eax
    cmp     rdx, HTTPASM_LENGTH_UNKNOWN
    setne   al                              ; HTTPASM_RESPONSE_LENGTH
    test    dword [rcx + httpasm_request.flags], HTTPASM_REQUEST_KEEP_ALIVE
    jnz     .persists
    or      eax, HTTPASM_RESPONSE_CLOSE
.persists:
    mov     [rsp + PT_RESPONSE + httpasm_response.flags], eax
    ; The server's HTTP/3 advertisement on an HTTPS connection's first final answer, as httpasm_exchange_respond gives it (exchange.asm says why this thread may look).
    xor     eax, eax
    mov     [rsp + PT_RESPONSE + httpasm_response.alt_svc_length], eax
    mov     [rsp + PT_RESPONSE + httpasm_response.alt_svc], rax
    mov     rcx, [rbx + exchange.conn]
    cmp     qword [rcx + conn.tls], 0
    je      .advertised
    cmp     dword [rcx + conn.advertised], 0
    jne     .advertised
    mov     rax, [rcx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     edx, [rax + server.alt_svc_length]
    mov     [rsp + PT_RESPONSE + httpasm_response.alt_svc_length], edx
    lea     rax, [rax + server.alt_svc]
    mov     [rsp + PT_RESPONSE + httpasm_response.alt_svc], rax
.advertised:
    ; Where head and content fit beside the request, they cost no block (exchange.room; no other part is ever put there).
    mov     esi, [rbx + exchange.room_octets]
    sub     rsi, completion_size + PT_FRAMING
    jbe     .no_room
    sub     rsi, [rsp + PT_COPIED]
    jbe     .no_room
    mov     r14, [rbx + exchange.room]
    mov     dword [r14 + completion.lent], 1
    lea     rdi, [r14 + completion_size]
    lea     rdx, [rsp + PT_RESPONSE]
    call    httpasm_h1_write_response
    test    rax, rax
    jnz     .head_written
.no_room:
    ; A block of its own. Nobody knows a head's size before it is written: 1 KiB at first, then twice as much until it fits.
    mov     qword [rsp + PT_ROOM], HA_ANSWER_HEAD
.allocate:
    mov     rdi, [rsp + PT_ROOM]
    add     rdi, completion_size + PT_FRAMING
    add     rdi, [rsp + PT_COPIED]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    mov     dword [r14 + completion.lent], 0
    lea     rdi, [r14 + completion_size]
    mov     rsi, [rsp + PT_ROOM]
    lea     rdx, [rsp + PT_RESPONSE]
    call    httpasm_h1_write_response
    test    rax, rax
    jnz     .head_written
    mov     rdi, r14
    call    free wrt ..plt
    shl     qword [rsp + PT_ROOM], 1
    jmp     .allocate
.head_written:
    js      .refused
    lea     rdi, [r14 + completion_size + rax]
    ; How its content is framed, which the writer has chosen: in chunks, by its length, or by the connection's end.
    mov     eax, [rsp + PT_RESPONSE + httpasm_response.flags]
    xor     ecx, ecx
    test    eax, HTTPASM_RESPONSE_CHUNKED
    jz      .no_chunks
    or      ecx, XF_CHUNKED
.no_chunks:
    test    eax, HTTPASM_RESPONSE_CLOSE
    jz      .stays
    or      ecx, XF_CLOSES
.stays:
    or      [r13 + xflow.flags], ecx
    cmp     dword [rsp + PT_RESPONSE + httpasm_response.alt_svc_length], 0
    je      .framed
    mov     rax, [rbx + exchange.conn]
    mov     dword [rax + conn.advertised], 1
.framed:
    ; The content behind it. rdi = where.
    test    dword [r13 + xflow.flags], XF_CHUNKED
    jz      .plain
    test    rbp, rbp
    jz      .chunk_done                     ; (a chunk of no octets would be the last one)
    call    .line_owed
    ; Its size in hexadecimal digits, without leading zeros.
    bsr     rcx, rbp
    and     ecx, ~3                         ; the lowest bit of the first digit
    lea     rsi, [rel s_hex]
.digit:
    mov     rax, rbp
    shr     rax, cl
    and     eax, 15
    mov     al, [rsi + rax]
    stosb
    sub     ecx, 4
    jns     .digit
    mov     ax, 0x0A0D
    stosw
    cmp     qword [rsp + PT_LOAN], 0
    jne     .chunk_lent
    mov     rsi, [r12 + httpasm_answer_part.octets]
    mov     rcx, rbp
    rep     movsb
    mov     ax, 0x0A0D
    stosw
    jmp     .chunk_done
.chunk_lent:
    or      dword [r13 + xflow.flags], XF_OWED
.chunk_done:
    test    r15d, HTTPASM_PART_END
    jz      .written
    call    .line_owed
    mov     eax, 0x0D0A0D30                 ; "0", two lines' ends
    stosd
    mov     al, 10
    stosb
    jmp     .written
.plain:
    mov     rcx, [rsp + PT_COPIED]
    mov     rsi, [r12 + httpasm_answer_part.octets]
    COPY_OCTETS
.written:
    lea     rcx, [r14 + completion_size]
    sub     rdi, rcx
    mov     [r14 + completion.length], rdi
    xor     eax, eax
    mov     [r14 + completion.stream], rax
    mov     dword [r14 + completion.kind], EK_TCP
    test    r15d, HTTPASM_PART_END
    jz      .not_closing
    test    dword [r13 + xflow.flags], XF_CLOSES
    setnz   al
.not_closing:
    mov     [r14 + completion.close], eax
    mov     rax, rdi                        ; over HTTP/1.1 what frames the content is counted with it: the worker sees octets, and not whose they are
    cmp     qword [rsp + PT_LOAN], 0
    je      .post
    add     rax, rbp
    jmp     .post

    ; --- HTTP/2 and HTTP/3: copies of the fields, for the worker to encode, and of the content.
.copies:
    test    r15d, HTTPASM_PART_BEGIN
    jnz     .head_checked
    test    rbp, rbp
    jnz     .head_fits
    cmp     dword [r12 + httpasm_answer_part.trailer_count], 0
    jne     .head_fits
    ; An end that brings nothing has room in the flow: it never fails for want of memory. (How much waits is read before it goes: behind that the exchange is the worker's.)
    mov     rbp, [r13 + xflow.posted]
    sub     rbp, [r13 + xflow.left]
    mov     edx, HP_PART | HTTPASM_PART_END
    xor     ecx, ecx
    call    .last_word
    mov     rax, rbp
    jmp     .taken
.head_checked:
    mov     rdi, [r12 + httpasm_answer_part.fields]
    mov     esi, [r12 + httpasm_answer_part.field_count]
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jnz     .bad_field
.head_fits:
    test    r15d, HTTPASM_PART_END
    jz      .fields_fit
    mov     rdi, [r12 + httpasm_answer_part.trailers]
    mov     esi, [r12 + httpasm_answer_part.trailer_count]
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jnz     .bad_field
.fields_fit:
    ; One block: the record, both lists with their strings, the content. What has to wait stays in it until it has left, so nothing is copied twice.
    mov     edi, PT_BLOCK + PT_DATA
    test    r15d, HTTPASM_PART_BEGIN
    jz      .head_sized
    mov     rsi, [r12 + httpasm_answer_part.fields]
    mov     ecx, [r12 + httpasm_answer_part.field_count]
    call    .sized
.head_sized:
    test    r15d, HTTPASM_PART_END
    jz      .fields_sized
    mov     rsi, [r12 + httpasm_answer_part.trailers]
    mov     ecx, [r12 + httpasm_answer_part.trailer_count]
    call    .sized
.fields_sized:
    add     rdi, [rsp + PT_COPIED]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    xor     eax, eax
    mov     [r14 + completion.lent], eax
    mov     [r14 + completion.close], eax
    mov     [r14 + completion.length], rax
    mov     [r14 + completion.fields], rax
    mov     [r14 + completion.field_count], eax
    mov     [r14 + xpart.trailers], rax
    mov     [r14 + xpart.trailer_count], eax
    movzx   eax, word [r12 + httpasm_answer_part.status]
    mov     [r14 + completion.status], eax
    mov     rax, [r13 + xflow.to_come]
    mov     [r14 + xpart.declared], rax     ; (with the head alone: all of it still)
    lea     rdi, [r14 + PT_BLOCK]
    test    r15d, HTTPASM_PART_BEGIN
    jz      .head_copied
    mov     [r14 + completion.fields], rdi
    mov     rsi, [r12 + httpasm_answer_part.fields]
    mov     ecx, [r12 + httpasm_answer_part.field_count]
    mov     [r14 + completion.field_count], ecx
    call    .copied
.head_copied:
    test    r15d, HTTPASM_PART_END
    jz      .fields_copied
    mov     [r14 + xpart.trailers], rdi
    mov     rsi, [r12 + httpasm_answer_part.trailers]
    mov     ecx, [r12 + httpasm_answer_part.trailer_count]
    mov     [r14 + xpart.trailer_count], ecx
    call    .copied
.fields_copied:
    add     rdi, PT_DATA
    mov     [r14 + completion.body], rdi
    mov     rcx, [rsp + PT_COPIED]
    mov     [r14 + completion.body_length], rcx
    mov     rsi, [r12 + httpasm_answer_part.octets]
    COPY_OCTETS
    mov     rax, [rbx + exchange.stream]
    mov     [r14 + completion.stream], rax
    mov     eax, [rbx + exchange.kind]
    mov     [r14 + completion.kind], eax
    mov     rax, rbp

.post:
    ; rax = the octets that count. Everything that says of the exchange how far it is comes before the push: behind an end the exchange is the worker's, and may be gone.
    add     rax, [r13 + xflow.posted]
    mov     [r13 + xflow.posted], rax
    mov     rbp, rax
    sub     rbp, [r13 + xflow.left]
    mov     rax, [rsp + PT_TO_COME]
    mov     [r13 + xflow.to_come], rax
    mov     rax, [rsp + PT_LOAN]
    mov     [r14 + completion.loan], rax
    lea     eax, [r15 + HP_PART]
    mov     [r14 + completion.part], eax
    call    .push
    mov     rax, rbp
    jmp     .taken
.waiting:
    mov     rax, [r13 + xflow.posted]
    sub     rax, [r13 + xflow.left]
.taken:
    ; What was lent and is copied, or not sent, is the program's again.
    test    r15d, HTTPASM_PART_LENT
    jz      .out
    cmp     qword [rsp + PT_LOAN], 0
    jne     .out
    mov     rbp, rax
    mov     rax, [r12 + httpasm_answer_part.done]
    mov     rdi, [r12 + httpasm_answer_part.context]
    call    ha_loan_tell
    mov     rax, rbp
.out:
    add     rsp, PT_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

.not_sent:
    ; (RFC 9110 9.3.2, 15.3.5, 15.4.5) What such an answer's content would be nobody reads, nor how much of it there is.
    xor     ebp, ebp
    mov     rax, [r13 + xflow.to_come]
    jmp     .counted
.nobody:
    ; The client has gone. An end is still taken, for the exchange is kept until it comes: the flow has room for it.
    test    r15d, HTTPASM_PART_END
    jz      .broken
    xor     ebp, ebp
    mov     qword [rsp + PT_LOAN], 0
    mov     edx, HP_PART | HTTPASM_PART_END
    xor     ecx, ecx
    call    .last_word
    xor     eax, eax
    jmp     .taken

.broken:
    mov     rax, -EPIPE
    jmp     .out
.invalid:
    mov     rax, -EINVAL
    jmp     .out
.no_memory_yet:
    mov     rax, -ENOMEM
    jmp     .out
.bad_status:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    jmp     .out
.bad_length:
    mov     rbp, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    jmp     .give_back
.wrong_length:
    mov     rbp, -EMSGSIZE
    jmp     .give_back
.bad_field:
    add     eax, HTTPASM_ERROR_RULE
    mov     rbp, rax
    neg     rbp
    jmp     .keep_nothing
.refused:
    lea     rbp, [rax - HTTPASM_ERROR_RULE] ; (the writer's -rule: the rule's code, apart from errno's)
    cmp     dword [r14 + completion.lent], 0
    jne     .keep_nothing
    mov     rdi, r14
    call    free wrt ..plt
    jmp     .keep_nothing
.no_memory:
    mov     rbp, -ENOMEM
.keep_nothing:
    mov     rdi, [rsp + PT_LOAN]
    call    free wrt ..plt                  ; (free(NULL) does nothing; its program hears nothing of it, by this function's word)
.give_back:
    ; Nothing was posted. What was not begun before is not begun now.
    test    r15d, HTTPASM_PART_BEGIN
    jz      .given_back
    mov     dword [r13 + xflow.flags], 0
    mov     dword [rbx + exchange.state], X_DEFERRED
.given_back:
    mov     rax, rbp
    jmp     .out

; .line_owed: the end of a chunk's line that went without it, for its content was lent. A local call. In: r13 = the flow, rdi = where. Out: rdi behind it. Clobbers the flags.
.line_owed:
    test    dword [r13 + xflow.flags], XF_OWED
    jz      .none_owed
    and     dword [r13 + xflow.flags], ~XF_OWED
    mov     word [rdi], 0x0A0D
    add     rdi, 2
.none_owed:
    ret

; .sized: how much room a list of fields takes, with its strings. A local call. In: rsi = the records, ecx = how many, rdi = the room so far. Out: rdi. Clobbers rax, rcx, rsi and the flags.
.sized:
    test    ecx, ecx
    jz      .none_owed
    mov     eax, [rsi + httpasm_field.name_length]
    add     rdi, rax
    mov     eax, [rsi + httpasm_field.value_length]
    lea     rdi, [rdi + rax + httpasm_field_size]
    add     rsi, httpasm_field_size
    dec     ecx
    jmp     .sized

; .copied: a list of fields, and its strings behind it. A local call.
;   In: rsi = the records, ecx = how many, rdi = where. Out: rdi behind the strings. Clobbers rax, rcx, rdx, rsi, r8-r11, xmm0, xmm1 and the flags.
.copied:
    mov     r11d, ecx
    mov     r9, rsi                         ; the program's record
    mov     r10, rdi                        ; its copy
    shl     rcx, 5
    add     rdi, rcx                        ; the strings, behind the last one
.record:
    test    r11d, r11d
    jz      .none_owed
    movdqu  xmm0, [r9]
    movdqu  xmm1, [r9 + 16]
    movdqu  [r10], xmm0
    movdqu  [r10 + 16], xmm1
    mov     [r10 + httpasm_field.name], rdi
    mov     rsi, [r9 + httpasm_field.name]
    mov     ecx, [r9 + httpasm_field.name_length]
    rep     movsb
    mov     [r10 + httpasm_field.value], rdi
    mov     rsi, [r9 + httpasm_field.value]
    mov     ecx, [r9 + httpasm_field.value_length]
    COPY_OCTETS
    add     r9, httpasm_field_size
    add     r10, httpasm_field_size
    dec     r11d
    jmp     .record

; .last_word: the exchange's last word, which needs no memory: it lies in the flow. A local call.
;   In: rbx = the exchange, r13 = its flow, edx = completion.part, rcx = an abort's error code. Clobbers every caller-saved register and r14.
.last_word:
    lea     r14, [r13 + xflow.final]
    mov     [r14 + completion.part], edx
    mov     [r14 + completion.body_length], rcx
    xor     eax, eax
    mov     [r14 + completion.length], rax
    mov     [r14 + completion.fields], rax
    mov     [r14 + completion.body], rax
    mov     [r14 + completion.loan], rax
    mov     [r14 + completion.status], eax
    mov     [r14 + completion.field_count], eax
    mov     dword [r14 + completion.lent], 1
    test    dword [r13 + xflow.flags], XF_CLOSES
    setnz   al
    mov     [r14 + completion.close], eax
    mov     rax, [rbx + exchange.stream]
    mov     [r14 + completion.stream], rax
    mov     eax, [rbx + exchange.kind]
    mov     [r14 + completion.kind], eax
    ; (on into .push)

; .push: a part goes onto its worker's stack, and the worker is rung if it sleeps (exchange.asm says why no wake is lost). A local call.
;   In: rbx = the exchange, r13 = its flow, r14 = the part, whose .part is set. Clobbers every caller-saved register.
.push:
    mov     [r14 + completion.exchange], rbx
    mov     rax, [rbx + exchange.conn]
    mov     [r14 + completion.conn], rax
    lea     rcx, [rax + qconn.worker]
    lea     rdx, [rax + conn.worker]
    cmp     dword [rbx + exchange.kind], EK_H3
    cmovne  rcx, rdx
    mov     rdi, [rcx]
    test    dword [r14 + completion.part], HTTPASM_PART_END
    jz      .pushed
    mov     dword [rbx + exchange.state], X_POSTED
    lock or dword [r13 + xflow.signals], XS_ENDED   ; (NO_MORE_EVENTS: there is a flow)
.pushed:
    mov     rax, [rdi + worker.queue]
.push_again:
    mov     [r14 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r14
    jnz     .push_again
    sub     rsp, 8                          ; (a local call's return address: aligned with it and this)
    call    ha_notify_worker
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_abort(httpasm_exchange *exchange, uint64_t error)
;   The exchange ends here, and its answer with it, whole or not: HTTP/2 and HTTP/3 reset the stream with the code. HTTP/1.1 has no other word for it than the connection's end: with 0 behind what went before, and
;   with any other code at once, by a reset (httpasm.h). Out: eax = 0; -EINVAL: it is not the program's to end, or the version has no such code (RFC 9113 6.4: 32 bits; RFC 9000 16: 62); -ENOMEM, where nothing of the
;   answer was begun: then it may be answered otherwise.
; -----------------------------------------------------------------------------
global httpasm_exchange_abort:function (httpasm_exchange_abort.end - httpasm_exchange_abort)
align 16
httpasm_exchange_abort:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    cmp     dword [rdi + exchange.kind], EK_QUIC
    je      .out
    cmp     qword [rdi + exchange.stream], 0
    je      .code_fits                      ; (HTTP/1.1 sends none)
    mov     rcx, rsi
    shr     rcx, 32
    jz      .code_fits
    cmp     dword [rdi + exchange.kind], EK_H3
    jne     .out
    shr     rcx, 62 - 32
    jnz     .out
.code_fits:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    call    ha_flow_get
    mov     r13, rax
    mov     eax, -ENOMEM
    test    r13, r13
    jz      .restore
    ; From the program's hands, whichever of the two it has it in, so that no other call of its ends it as well.
    mov     eax, X_ANSWERING
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .ours
    mov     eax, X_DEFERRED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .ours
    mov     eax, -EINVAL
    jmp     .restore
.ours:
    mov     edx, HP_PART | HTTPASM_PART_END | HP_ABORT
    mov     rcx, r12
    call    httpasm_exchange_part.last_word
    xor     eax, eax
.restore:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
.out:
    ret
.end:

; =============================================================================
; The worker's side over HTTP/1.1
; =============================================================================

; -----------------------------------------------------------------------------
; ha_part_taken: a part of an answer over HTTP/1.1 or HTTP/2 came to its connection's worker: ha_completion_apply's for parts.
;   In: rdi = the part (struc completion, .part not 0), which is this function's. Out: eax = 0: the connection may have something new to send; 1: it has not. Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_part_taken:function hidden (ha_part_taken.end - ha_part_taken)
align 16
ha_part_taken:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     r15, rdi
    mov     r13, [r15 + completion.conn]
    mov     rbx, [r13 + conn.worker]
    mov     r14d, [r15 + completion.part]
    test    r14d, HTTPASM_PART_END
    jz      .owed_still
    dec     dword [r13 + conn.deferred]     ; the program's last word on it: one answer fewer outstanding on its connection
.owed_still:
    cmp     qword [r15 + completion.stream], 0
    jne     .h2
    test    dword [r13 + conn.flags], C_ZOMBIE
    jnz     .nobody
    bt      r14d, HP_ABORT_BIT
    jnc     .in_order
    cmp     qword [r15 + completion.body_length], 0
    jne     .cut
.in_order:
    test    dword [r13 + conn.flags], C_CLOSE_AFTER | C_DRAINING
    jnz     .unwanted
    ; Behind those that came before it.
    mov     r12, [r15 + completion.exchange]
    mov     rax, [r12 + exchange.flow]
    mov     qword [r15 + completion.next], 0
    mov     rcx, [rax + xflow.last]
    mov     [rax + xflow.last], r15
    test    rcx, rcx
    jz      .the_first
    mov     [rcx + completion.next], r15
    jmp     .queued
.the_first:
    mov     [rax + xflow.first], r15
.queued:
    mov     rdi, r13
    call    ha_parts_go
.sent:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.nobody:
    ; Its client is gone: what was lent is the program's again, and behind the last answer that was owed the connection goes.
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
.nobody_waits:
    mov     eax, 1
    test    r14d, HTTPASM_PART_END
    jz      .out
    cmp     dword [r13 + conn.deferred], 0
    jne     .out
    dec     qword [rbx + worker.zombies]
    mov     rdi, r13
    call    ha_conn_release                 ; (its flow goes with it: ha_conn_free)
.nothing_new:
    mov     eax, 1
    jmp     .out
.h2:
    mov     rdi, r13
    mov     rsi, r15
    call    ha_h2_part
    test    dword [r13 + conn.flags], C_ZOMBIE
    jnz     .nobody_waits
    jmp     .sent
.unwanted:
    ; Nothing leaves behind what ended the connection: an answer before this one, a broken layer of TLS, or a part for which there was no memory.
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
    test    r14d, HTTPASM_PART_END
    jz      .nothing_new
    mov     rdi, r13
    cmp     qword [r13 + conn.ahead], 0
    jne     .one_of_several
    call    parts_over
    jmp     .nothing_new
.one_of_several:
    call    ha_ahead_dropped
    jmp     .nothing_new
.cut:
    ; Broken off at once: what went before it and has not left does not leave any more, and the connection is gone. (The word itself lies in the flow: there is nothing of it to free.)
    mov     rdi, r13
    call    ha_conn_reset
    jmp     .nothing_new
.end:

; -----------------------------------------------------------------------------
; parts_over: the program has said its last word on the one request that an HTTP/1.1 connection had with it: the connection goes on, with what its input holds or with its end.
;   In: rdi = conn (open; no conn.ahead). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
parts_over:
    push    rdi                             ; (aligned for the call)
    and     dword [rdi + conn.flags], ~(C_DEFERRED | C_HELD)
    call    ha_conn_finish
    pop     rdi
    jmp     ha_set_interest                 ; (a tail call) reading resumes

; -----------------------------------------------------------------------------
; ha_part_dropped: a part that goes nowhere: what was lent to it is over, and its block is freed.
;   In: rdi = the part, rsi = the worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_part_dropped:function hidden (ha_part_dropped.end - ha_part_dropped)
align 16
ha_part_dropped:
    mov     rdx, rdi
    mov     rdi, [rdx + completion.loan]
    call    ha_loan_over                    ; (clobbers rax alone)
    cmp     dword [rdx + completion.lent], 0
    jne     .out                            ; (the exchange's room, or the flow's)
    mov     rdi, rdx
    jmp     free wrt ..plt                  ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_parts_drop: an exchange's parts that wait go nowhere: its connection is over, or nothing may leave behind what has.
;   In: rdi = the exchange, rsi = the worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_parts_drop:function hidden (ha_parts_drop.end - ha_parts_drop)
align 16
ha_parts_drop:
    mov     rax, [rdi + exchange.flow]
    test    rax, rax
    jz      .none
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     r12, rsi
    mov     rbx, [rax + xflow.first]
    mov     qword [rax + xflow.first], 0
    mov     qword [rax + xflow.last], 0
.next:
    test    rbx, rbx
    jz      .out
    mov     rdi, rbx
    mov     rbx, [rbx + completion.next]
    mov     rsi, r12
    call    ha_part_dropped
    jmp     .next
.out:
    pop     r13
    pop     r12
    pop     rbx
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_parts_write: the parts that wait of one answer go into its connection's output, as far as they may: all of them, or up to one whose content was lent, for that is always the last thing that a connection
; has to send.
;   In: rdi = conn (open), rsi = the exchange whose turn it is. Out: eax = 0: the answer goes on, or what it brought last has to leave first; 1: all of it is in the output; 2: likewise, and nothing may follow
;   on the connection: the answer said so, or broke off. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PW_ENDS     equ 0                           ; 1: nothing may follow this part
PW_FRAME    equ 16                          ; five pushes + 16: aligned for the calls
global ha_parts_write:function hidden (ha_parts_write.end - ha_parts_write)
align 16
ha_parts_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PW_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, [r12 + exchange.flow]
    test    r13, r13
    jz      .goes_on                        ; (a whole answer's exchange, or one that nobody has answered)
.part:
    test    dword [rbx + conn.flags], C_LOAN
    jnz     .goes_on
    mov     r15, [r13 + xflow.first]
    test    r15, r15
    jz      .goes_on
    mov     rax, [r15 + completion.next]
    mov     [r13 + xflow.first], rax
    test    rax, rax
    jnz     .taken
    mov     [r13 + xflow.last], rax
.taken:
    or      dword [rbx + conn.flags], C_PARTS
    test    dword [r13 + xflow.flags], XF_CHUNKED | XF_NO_CONTENT
    jnz     .framed
    cmp     qword [r13 + xflow.to_come], HTTPASM_LENGTH_UNKNOWN     ; (for good, where nobody has said a length)
    jne     .framed
    or      dword [rbx + conn.flags], C_CUT ; its end is the connection's: until the last part is there, that would cut it
.framed:
    mov     r14d, [r15 + completion.part]
    mov     rax, [r15 + completion.length]
    mov     rcx, [r15 + completion.loan]
    test    rcx, rcx
    jz      .counted
    add     rax, [rcx + loan.left]
.counted:
    add     [r13 + xflow.applied], rax
    mov     rdi, rbx
    mov     rsi, r15
    call    ha_conn_append                  ; (the loan is the connection's now, or over)
    test    eax, eax
    jnz     .no_memory
    mov     eax, [r15 + completion.close]
    bt      r14d, HP_ABORT_BIT
    adc     eax, 0                          ; an answer that breaks off says so by the connection's end
    mov     [rsp + PW_ENDS], eax
    call    .block_over
    test    r14d, HTTPASM_PART_END
    jz      .part
    and     dword [rbx + conn.flags], ~C_PARTS
    bt      r14d, HP_ABORT_BIT
    jc      .broke_off
    and     dword [rbx + conn.flags], ~C_CUT    ; it is whole
.broke_off:
    cmp     dword [rsp + PW_ENDS], 1        ; (CF: 0)
    mov     eax, 2
    sbb     eax, 0
    jmp     .out
.no_memory:
    ; The client can never have the answer whole. What went before it leaves, and then the connection ends.
    call    .block_over
    mov     rsi, [rbx + conn.worker]
    mov     rdi, r12
    call    ha_parts_drop
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r12
    call    ha_exchange_gone                ; (unless this was the program's last word it still goes on, for nobody)
    and     dword [rbx + conn.flags], ~C_PARTS
    mov     eax, 2
    jmp     .out
.goes_on:
    xor     eax, eax
.out:
    add     rsp, PW_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
; .block_over: a part's block is needed no more. A local call. In: r15. Clobbers every caller-saved register.
.block_over:
    cmp     dword [r15 + completion.lent], 0
    jne     .lies_still
    sub     rsp, 8
    mov     rdi, r15
    call    free wrt ..plt
    add     rsp, 8
.lies_still:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_parts_go: something has changed for a connection whose answer comes in parts: one came, or what was lent to one has left. What may go now goes into the output, and behind the last part the connection goes
; on, with the answers that it has beside it (struc ahead) or with its next request.
;   In: rdi = conn (open). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_parts_go:function hidden (ha_parts_go.end - ha_parts_go)
align 16
ha_parts_go:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    lea     rsi, [rbx + conn.exchange]
    mov     rax, [rbx + conn.ahead]
    test    rax, rax
    jz      .whose
    mov     rsi, [rax + ahead.turn]         ; (the part that came may be another's, and waits with its exchange then)
.whose:
    call    ha_parts_write
    test    eax, eax
    jz      .out
    mov     rdi, rbx
    lea     esi, [rax - 1]                  ; 1: nothing may follow
    cmp     qword [rbx + conn.ahead], 0
    jne     .ahead
    test    esi, esi
    jz      .over
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
    cmp     dword [rbx + conn.deferred], 0
    jne     .out                            ; (it broke off for want of memory, and the program has not said its last word: ha_part_taken's .unwanted)
.over:
    pop     rbx
    jmp     parts_over                      ; (a tail call)
.ahead:
    pop     rbx
    jmp     ha_ahead_written                ; (likewise)
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_parts_left: a connection has just sent something while an answer in parts is under way: how much of that has left, and whether whoever waits for room has it now.
;   In: rdi = conn. Nothing where the last part went into the output meanwhile, behind what had been lent: nobody waits for room then. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_parts_left:function hidden (ha_parts_left.end - ha_parts_left)
align 16
ha_parts_left:
    test    dword [rdi + conn.flags], C_PARTS
    jz      .over
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    lea     r12, [rbx + conn.exchange]
    mov     rax, [rbx + conn.ahead]
    test    rax, rax
    jz      .whose
    mov     r12, [rax + ahead.turn]
.whose:
    mov     r12, [r12 + exchange.flow]
    call    ha_conn_waiting
    mov     rcx, [r12 + xflow.applied]
    sub     rcx, rax                        ; (nothing is ever behind this answer's own octets; what waits before them is an earlier answer's, and then none of these has left)
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r12
    call    ha_flow_left
    add     rsp, 8
    pop     r12
    pop     rbx
.over:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_flow_left: so much of an answer has left, in all.
;   In: rdi = the connection's worker, on its thread, rsi = the answer's flow, rcx = the octets (signed; fewer than were said before: nothing). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_flow_left:function hidden (ha_flow_left.end - ha_flow_left)
align 16
ha_flow_left:
    cmp     rcx, [rsi + xflow.left]
    jle     .out
    mov     rax, rcx
    xchg    rax, [rsi + xflow.left]         ; (a full barrier, before the look at who waits: httpasm_exchange_watch has one behind its question)
    test    dword [rsi + xflow.signals], XS_ROOM
    jz      .out
    mov     rax, [rsi + xflow.posted]
    sub     rax, rcx
    cmp     rax, [rsi + xflow.room]
    ja      .out
    mov     edx, XS_ROOM
    jmp     ha_flow_raise                   ; (a tail call)
.out:
    ret
.end:
