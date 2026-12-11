; =============================================================================
; h3/h3_frame.asm - (M4 step 7b) HTTP/3's frames (RFC 9114 7) and its unidirectional streams' headers (6.2), sans-
; I/O: a reader per stream in HTTPASM_H3_READER_SIZE octets of the caller's memory, fed the stream's octets in pieces
; of any size - as QUIC hands them over, a STREAM frame's new octets at a time, gone after the call - one event a
; call; and the writers of the frames this side sends. Nothing is allocated, nothing is copied but the few octets of a
; header or a varint cut across calls (h3rd.hold).
;
; A frame is Type, Length (QUIC's variable-length integers, RFC 9000 16: any of the four lengths) and a payload of
; Length octets (7.1). What the reader does with each type depends on the stream and on who sends it (7.2, Table 1),
; one octet per stream and type below 16 in h3_place:
;   DATA, HEADERS   request and push streams: FRAME (the payload's length), PAYLOAD spans in place, END - the field
;                   section is QPACK's to decode and the message's framing (4.1) the engine's.
;   CANCEL_PUSH,    the control stream: one varint, the whole payload (7.1-5: none short, none over -
;   GOAWAY,         RFC9114-7.1-5#2, RFC9114-10.8-1; (M4 step 12b) a length past 8 octets, a varint's most, is
;                   refused at the header, nothing awaited): FRAME once whole, with the value. A server's GOAWAY names a
;   MAX_PUSH_ID     client-initiated bidirectional stream (RFC9114-7.2.6-3); a client never takes MAX_PUSH_ID
;                   (RFC9114-7.2.7-3#2). Whether a value may come (push IDs allowed, GOAWAY's IDs only falling,
;                   MAX_PUSH_ID's only rising) is the connection's state: the engine's.
;   SETTINGS        the control stream, first and once (RFC9114-6.2.1-2#2, RFC9114-7.2.4-2#3): FRAME, a SETTING per
;                   identifier this side knows (QPACK_MAX_TABLE_CAPACITY, MAX_FIELD_SECTION_SIZE,
;                   QPACK_BLOCKED_STREAMS), END. Identifiers it does not know, the reserved ones (0x1f * N + 0x21)
;                   among them, are ignored (RFC9114-7.2.4-9, RFC9114-7.2.4.1-3#2); HTTP/2's (0x00, 0x02-0x05) fail
;                   H3_SETTINGS_ERROR (RFC9114-7.2.4.1-5#2), as does a known one twice (RFC9114-7.2.4-6#2's MAY,
;                   taken: a peer that says two things means neither); a payload ending inside a pair fails
;                   H3_FRAME_ERROR.
;   PUSH_PROMISE    a server's, on a request stream, to this client: its push ID, then FRAME (the push ID, the field
;                   section's length), PAYLOAD spans, END (a payload ending inside the push ID: H3_FRAME_ERROR).
;   HTTP/2's        0x02, 0x06, 0x08, 0x09 on any stream: H3_FRAME_UNEXPECTED (RFC9114-7.2.8-3#2).
;   any other       skipped whole, never reported (RFC9114-9-4#1, RFC9114-7.2.8-1#2) - but as the control stream's
;                   first frame: H3_MISSING_SETTINGS (RFC9114-9-4#3).
; A frame where it may not be fails H3_FRAME_UNEXPECTED: DATA and HEADERS on the control stream (RFC9114-7.2.1-2#2,
; RFC9114-7.2.2-3), CANCEL_PUSH, SETTINGS, GOAWAY and MAX_PUSH_ID elsewhere (RFC9114-7.2.3-5, RFC9114-7.2.4-3#2,
; RFC9114-7.2.6-5, RFC9114-7.2.7-2), PUSH_PROMISE to a server or on the control stream (RFC9114-7.2.5-9#2,
; RFC9114-7.2.5-8). Each refusal is decided from the frame header, before any of the payload comes.
;
; A unidirectional stream the peer opened (HTTPASM_H3_READ_UNI) starts with its type, read before anything else
; (RFC9114-6.2-8), and reported (STREAM): control (its frames follow), push (a server's alone: a client's fails
; H3_STREAM_CREATION_ERROR, RFC9114-6.2.2-3; its push ID follows, reported with the type, then its frames), QPACK's
; encoder and decoder streams (their octets handed over in place, as PAYLOAD), any other type - the reserved ones
; included - discarded: every octet taken, nothing reported, no error (RFC9114-6.2-7#1 and #3, RFC9114-6.2.3-1#2,
; RFC9114-9-4#2; the caller may abort reading instead, with H3_STREAM_CREATION_ERROR: RFC9114-6.2-7#2). Which of the
; peer's streams may exist once (a second control stream, a second QPACK stream) is the connection's to judge.
;
; httpasm_h3_reader_end judges the stream's clean end (its FIN, everything before it given): inside a frame,
; H3_FRAME_ERROR (RFC9114-7.1-6); the control stream or a QPACK stream ever, H3_CLOSED_CRITICAL_STREAM
; (RFC9114-6.2.1-2#6, RFC9204-4.2-4#3); before a unidirectional stream's header is whole, nothing at all
; (RFC9114-6.2-10).
;
; Errors are connection errors, returned as the negated HTTP/3 error code (8.1; httpasm_quic_frame_read returns
; QUIC's the same way), for the caller's CONNECTION_CLOSE; after one the reader reports it again on every call.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "h3/h3.inc"

extern ha_quic_varint_take                  ; quic/quic_frame.asm: r14 the cursor, r13 the end; rax, CF
extern ha_quic_varint_put                   ; quic/quic_frame.asm: rdi the cursor, r13 the end, rax; CF
extern httpasm_quic_varint_size             ; quic/quic_wire.asm: rdi; rax (a leaf: changes only rax and rdi)

H3_WRITE_HEAD_TYPES         equ 0xDC03      ; httpasm_h3_write_head: the types below 16 it writes, by bit - DATA,
                                            ; HEADERS, 0x0a-0x0c, 0x0e, 0x0f (none of them RFC 9114's control
                                            ; frames or HTTP/2's reserved)

section .rodata
; h3_place: the action for a frame of type 0-15, one row of 16 per (stream kind << 1 | the peer is the server):
; request from a client, request from a server, control from a client, control from a server, push (from a client:
; never read - such a stream fails at its type), push from a server. Types 16 and up are skipped wherever they come.
;           DATA       HEADERS    0x02 (h2)  CANCEL_P.  SETTINGS   PUSH_PROM. 0x06 (h2)  GOAWAY
;           0x08 (h2)  0x09 (h2)  0x0a       0x0b       0x0c       MAX_PUSH_I 0x0e       0x0f
h3_place:
    db H3A_PASS,       H3A_PASS,       H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP,       H3A_SKIP,       H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP
    db H3A_PASS,       H3A_PASS,       H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_PROMISE,    H3A_UNEXPECTED, H3A_UNEXPECTED
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP,       H3A_SKIP,       H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP
    ; the control stream: SETTINGS here is always a second one (the first is taken before this table is read)
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_VALUE,      H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_VALUE
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP,       H3A_SKIP,       H3A_VALUE,      H3A_SKIP,       H3A_SKIP
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_VALUE,      H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_VALUE
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP,       H3A_SKIP,       H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP
    times 16 db H3A_UNEXPECTED
    db H3A_PASS,       H3A_PASS,       H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_UNEXPECTED
    db H3A_UNEXPECTED, H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP,       H3A_SKIP,       H3A_UNEXPECTED, H3A_SKIP,       H3A_SKIP

section .text

; The reader's layout is exactly the size httpasm.h gives callers (HTTPASM_H3_READER_SIZE): a TIMES of a negative count
; stops the build, of 0 assembles nothing (NASM's %if cannot read struc sizes).
times -((h3rd_size - HTTPASM_H3_READER_SIZE) * (h3rd_size - HTTPASM_H3_READER_SIZE)) db 0

; -----------------------------------------------------------------------------
; int httpasm_h3_reader_init(httpasm_h3_reader *reader, uint32_t kind)
;   Makes reader (HTTPASM_H3_READER_SIZE octets) a reader of one stream from its first octet: kind is
;   HTTPASM_H3_READ_REQUEST (a request stream) or HTTPASM_H3_READ_UNI (a unidirectional stream the peer opened), with
;   HTTPASM_H3_READ_FROM_SERVER when the peer is the server. Returns 0; or -1 for any other kind, the reader untouched.
;   A leaf: clobbers rax, rcx, xmm0 and the flags.
; -----------------------------------------------------------------------------
global httpasm_h3_reader_init:function (httpasm_h3_reader_init.end - httpasm_h3_reader_init)
align 16
httpasm_h3_reader_init:
    mov     eax, esi
    and     eax, ~HTTPASM_H3_READ_FROM_SERVER
    cmp     eax, HTTPASM_H3_READ_UNI
    ja      .refused                        ; a kind this reader has no rules for
    pxor    xmm0, xmm0                      ; nothing held, no flag, no frame: every field 0
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm0
    movdqu  [rdi + 32], xmm0
    mov     ecx, esi
    and     ecx, HTTPASM_H3_READ_FROM_SERVER ; the side; the kind's low byte H3K_REQUEST (0) - a unidirectional
                                            ; stream's own kind is written when its type is read, and nothing reads
                                            ; the kind before (H3S_STREAM_TYPE, H3S_STREAM_PUSH: h3.inc)
    test    eax, eax
    jz      .kind                           ; a request stream: its first frame header next (H3S_HEAD)
    mov     dword [rdi + h3rd.state], H3S_STREAM_TYPE
.kind:
    mov     [rdi + h3rd.kind], ecx
    xor     eax, eax
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; h3_gather: count varints (1 or 2) at the cursor, across calls: a run cut by the input's end is kept in .hold, and the
; next call completes it from its own input (QUIC's octets are the caller's only during the call that gives them).
;   In: rbx = the reader, r14 = the cursor, r13 = the limit (the input's end, or the payload's when that comes first;
;       r14 <= r13), ecx = count.
;   Out: CF clear - whole: rax = the first, rdx = the second (count 2; else 0), r14 past the octets taken from the
;        input, .held 0. CF set - not whole before the limit: every octet up to it kept in .hold (taken), r14 = r13.
;   Clobbers rcx, rdi, r8-r11 and the flags; keeps rsi.
; -----------------------------------------------------------------------------
align 16
h3_gather:
    mov     r9d, ecx
    xor     edx, edx
    cmp     dword [rbx + h3rd.held], 0
    jne     .held
    ; Nothing held: the run read in place, the usual case (a whole header in the STREAM frame that carries it).
    mov     r10, r14                        ; where the run starts, should it not be whole here
    call    ha_quic_varint_take
    jc      .keep
    cmp     r9d, 1
    je      .whole
    mov     rdi, rax
    call    ha_quic_varint_take
    jc      .keep
    mov     rdx, rax
    mov     rax, rdi
.whole:
    clc
    ret
.keep:
    ; Not whole before the limit: the run's octets so far - fewer than 16, since 16 hold any two varints - kept.
    mov     r14, r10
.keep_octet:
    cmp     r14, r13
    jae     .short
    movzx   eax, byte [r14]
    mov     ecx, [rbx + h3rd.held]
    mov     [rbx + h3rd.hold + rcx], al
    inc     dword [rbx + h3rd.held]
    inc     r14
    jmp     .keep_octet
.short:
    stc
    ret
.held:
    ; Octets held from an earlier call, never a whole run: the input's added one at a time, the run parsed from .hold
    ; after each (at most 16 parses of at most two varints, and only for a run cut across calls), so the first parse
    ; that succeeds has used every held octet and none past the run.
    cmp     r14, r13
    jae     .short                          ; nothing more before the limit
    movzx   eax, byte [r14]
    inc     r14
    mov     ecx, [rbx + h3rd.held]
    mov     [rbx + h3rd.hold + rcx], al
    inc     ecx
    mov     [rbx + h3rd.held], ecx
    mov     r10, r14                        ; the input's cursor and limit, while the varint reader walks .hold
    mov     r11, r13
    lea     r14, [rbx + h3rd.hold]
    lea     r13, [r14 + rcx]
    call    ha_quic_varint_take
    jc      .more
    cmp     r9d, 1
    je      .held_whole
    mov     rdi, rax
    call    ha_quic_varint_take
    jc      .more
    mov     rdx, rax
    mov     rax, rdi
.held_whole:
    mov     r14, r10
    mov     r13, r11
    mov     dword [rbx + h3rd.held], 0
    clc
    ret
.more:
    mov     r14, r10
    mov     r13, r11
    jmp     .held

; -----------------------------------------------------------------------------
; h3_payload_gather: h3_gather inside the current frame's payload - the limit the input's end or the payload's,
; whichever comes first - with .left less every octet taken (a held octet is taken).
;   In: rbx = the reader, r14 = the cursor, r15 = the input's end, ecx = count.
;   Out: as h3_gather; when not whole (CF set), .left = 0 says the payload ended inside the run - the frame's error -
;   and anything else that the input did, every octet of it taken. Clobbers as h3_gather, and rsi and r13.
; -----------------------------------------------------------------------------
align 16
h3_payload_gather:
    mov     rsi, [rbx + h3rd.left]
    mov     r13, r15
    sub     r13, r14                        ; the input left
    cmp     r13, rsi
    cmova   r13, rsi                        ; no further than the payload
    add     r13, r14                        ; the limit
    mov     rsi, r14                        ; where the taking starts (h3_gather keeps rsi)
    call    h3_gather
    mov     rdi, r14
    jc      .cut
    sub     rdi, rsi
    sub     [rbx + h3rd.left], rdi
    clc
    ret
.cut:
    sub     rdi, rsi
    sub     [rbx + h3rd.left], rdi
    stc
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_h3_read(httpasm_h3_reader *reader, const uint8_t *in, size_t length, httpasm_h3_event *event)
;   Reads the stream's next octets, in[0..length), up to the first thing to report, into *event (every field it
;   does not name 0; this file's header says which event carries what). Returns the octets taken - give the rest
;   again, with whatever comes after it, in the next call - or a connection error, -HTTPASM_H3_*: FRAME_UNEXPECTED,
;   MISSING_SETTINGS, FRAME_ERROR, SETTINGS_ERROR, ID_ERROR, STREAM_CREATION_ERROR (each reported again by every later
;   call). HTTPASM_H3_EVENT_NONE means every octet given was taken and nothing more is to report: give more. A PAYLOAD
;   event's octets are the input's own, valid as long as the caller's buffer is. END and an empty payload's events
;   take no octet: a call with length 0 still reports them.
;   In: rdi, rsi, rdx, rcx. Out: rax. Clobbers rcx, rdx, rsi, rdi, r8-r11, xmm0 and the flags.
; -----------------------------------------------------------------------------
RD_FRAME        equ 8                       ; six pushes + 8: the calls below see an aligned stack

global httpasm_h3_read:function (httpasm_h3_read.end - httpasm_h3_read)
align 16
httpasm_h3_read:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RD_FRAME
    mov     rbx, rdi                        ; the reader
    mov     rbp, rsi                        ; the input's start: taken = r14 - rbp
    mov     r14, rsi                        ; the cursor
    lea     r15, [rsi + rdx]                ; the input's end
    mov     r12, rcx                        ; the event
    pxor    xmm0, xmm0                      ; NONE, every field 0: each event sets only its own
    movdqu  [r12], xmm0
    movdqu  [r12 + 16], xmm0
    movdqu  [r12 + 32], xmm0

.next:
    ; One state at a time, until an event or the input's end: a payload's octets first (most of a stream).
    mov     eax, [rbx + h3rd.state]
    cmp     eax, H3S_PASS
    je      .pass
    cmp     eax, H3S_HEAD
    je      .head
    cmp     eax, H3S_SKIP
    je      .skip
    cmp     eax, H3S_PAIRS
    je      .pairs
    cmp     eax, H3S_VALUE
    je      .value
    cmp     eax, H3S_PUSH_ID
    je      .push_id
    cmp     eax, H3S_STREAM_TYPE
    je      .stream_type
    cmp     eax, H3S_STREAM_PUSH
    je      .stream_push
    cmp     eax, H3S_RAW
    je      .raw
    cmp     eax, H3S_DISCARD
    je      .discard
    ; H3S_BROKEN: the connection error already reported, again; nothing taken.
    mov     rax, [rbx + h3rd.left]
    neg     rax
    jmp     .out

.head:
    ; A frame header: Type, Length.
    mov     r13, r15
    mov     ecx, 2
    call    h3_gather
    jc      .taken                          ; cut by the input's end: held, every octet taken
    mov     [rbx + h3rd.type], rax
    mov     [rbx + h3rd.left], rdx
    mov     ecx, [rbx + h3rd.kind]
    movzx   edx, cl                         ; H3K_*
    cmp     edx, H3K_CONTROL
    jne     .place
    test    dword [rbx + h3rd.flags], H3F_SETTINGS
    jnz     .place
    ; The control stream's first frame is SETTINGS, or the connection fails - whatever came instead, HTTP/2's and
    ; unknown types included (RFC9114-6.2.1-2#2, RFC9114-9-4#3).
    cmp     rax, HTTPASM_H3_FRAME_SETTINGS
    jne     .missing_settings
    or      dword [rbx + h3rd.flags], H3F_SETTINGS
    mov     dword [rbx + h3rd.state], H3S_PAIRS
    jmp     .frame
.place:
    cmp     rax, 16
    jae     .skip_frame                     ; past every type RFC 9114 and HTTP/2 define: skipped (RFC9114-9-4#1)
    and     ecx, HTTPASM_H3_READ_FROM_SERVER
    shr     ecx, 8                          ; 1 when the peer is the server
    lea     ecx, [rcx + rdx * 2]            ; the row
    shl     ecx, 4
    add     ecx, eax
    lea     rdx, [rel h3_place]
    movzx   ecx, byte [rdx + rcx]
    cmp     ecx, H3A_PASS
    je      .pass_frame
    cmp     ecx, H3A_SKIP
    je      .skip_frame
    cmp     ecx, H3A_VALUE
    je      .value_frame
    cmp     ecx, H3A_PROMISE
    je      .promise_frame
    mov     eax, HTTPASM_H3_FRAME_UNEXPECTED ; H3A_UNEXPECTED: decided from the header, before the payload comes
    jmp     .error
.pass_frame:
    mov     dword [rbx + h3rd.state], H3S_PASS
.frame:
    ; FRAME: the type, and the payload's length (SETTINGS' too).
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_FRAME
    mov     rax, [rbx + h3rd.type]
    mov     [r12 + httpasm_h3_event.type], rax
    mov     rax, [rbx + h3rd.left]
    mov     [r12 + httpasm_h3_event.value], rax
    jmp     .taken
.skip_frame:
    mov     dword [rbx + h3rd.state], H3S_SKIP
    jmp     .skip
.value_frame:
    ; (M4 step 12b) CANCEL_PUSH's, GOAWAY's and MAX_PUSH_ID's payload is one varint, 8 octets at most: a longer length
    ; can only hold octets after it (RFC9114-7.1-5#2), refused here, from the header - nothing held towards a length
    ; the peer may never send (h3spec sends a GOAWAY of 2^30 octets and none of them).
    cmp     qword [rbx + h3rd.left], 8
    ja      .frame_error
    mov     dword [rbx + h3rd.state], H3S_VALUE
    jmp     .value
.promise_frame:
    mov     dword [rbx + h3rd.state], H3S_PUSH_ID
    jmp     .push_id

.pass:
    ; DATA's or HEADERS' payload, or PUSH_PROMISE's field section: as much as the input holds, in place.
    mov     rcx, [rbx + h3rd.left]
    test    rcx, rcx
    jz      .end_event                      ; every octet handed over: END
    mov     rax, r15
    sub     rax, r14
    jz      .taken                          ; nothing given (NONE)
    cmp     rax, rcx
    cmova   rax, rcx                        ; no further than the payload
    sub     [rbx + h3rd.left], rax
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_PAYLOAD
    mov     rcx, [rbx + h3rd.type]
    mov     [r12 + httpasm_h3_event.type], rcx
    mov     [r12 + httpasm_h3_event.data], r14
    mov     [r12 + httpasm_h3_event.size], rax
    add     r14, rax
    jmp     .taken
.end_event:
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_END
    mov     rax, [rbx + h3rd.type]
    mov     [r12 + httpasm_h3_event.type], rax
    mov     dword [rbx + h3rd.state], H3S_HEAD
    jmp     .taken

.skip:
    ; An unknown frame's payload: taken and dropped, as much as the input holds (an empty one at once).
    mov     rcx, [rbx + h3rd.left]
    mov     rax, r15
    sub     rax, r14
    cmp     rax, rcx
    cmova   rax, rcx
    add     r14, rax
    sub     rcx, rax
    mov     [rbx + h3rd.left], rcx
    jnz     .taken                          ; more of it to come, and every octet given taken (NONE)
    mov     dword [rbx + h3rd.state], H3S_HEAD
    jmp     .next

.pairs:
    ; SETTINGS' payload: one pair at a time.
    mov     rcx, [rbx + h3rd.left]
    mov     eax, [rbx + h3rd.held]
    or      rax, rcx
    jz      .end_event                      ; every pair read (nothing held, nothing left): END
    mov     ecx, 2
    call    h3_payload_gather
    jc      .cut
    cmp     rax, HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS
    ja      .next                           ; an identifier this side does not know: ignored (RFC9114-7.2.4-9)
    cmp     eax, HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    je      .qpack_cap
    cmp     eax, HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    je      .field_size
    cmp     eax, HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS
    je      .qpack_block
    jmp     .settings_error                 ; 0x00, 0x02-0x05: HTTP/2's (RFC9114-7.2.4.1-5#2)
.qpack_cap:
    mov     ecx, H3F_QPACK_CAP
    jmp     .setting
.field_size:
    mov     ecx, H3F_FIELD_SIZE
    jmp     .setting
.qpack_block:
    mov     ecx, H3F_QPACK_BLOCK
.setting:
    test    [rbx + h3rd.flags], ecx
    jnz     .settings_error                 ; twice in the frame (RFC9114-7.2.4-6#2's MAY, taken)
    or      [rbx + h3rd.flags], ecx
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_SETTING
    mov     qword [r12 + httpasm_h3_event.type], HTTPASM_H3_FRAME_SETTINGS
    mov     [r12 + httpasm_h3_event.id], rax
    mov     [r12 + httpasm_h3_event.value], rdx
    jmp     .taken

.value:
    ; CANCEL_PUSH's, GOAWAY's or MAX_PUSH_ID's one varint, which is the whole payload.
    mov     ecx, 1
    call    h3_payload_gather
    jc      .cut
    cmp     qword [rbx + h3rd.left], 0
    jne     .frame_error                    ; octets after it (RFC9114-7.1-5#2, RFC9114-10.8-1)
    mov     rcx, [rbx + h3rd.type]
    cmp     rcx, HTTPASM_H3_FRAME_GOAWAY
    jne     .value_whole
    test    dword [rbx + h3rd.kind], HTTPASM_H3_READ_FROM_SERVER
    jz      .value_whole                    ; a client's GOAWAY names a push ID: any value (5.2)
    test    al, 3
    jnz     .id_error                       ; a server's names a client-initiated bidirectional stream (RFC9114-7.2.6-3)
.value_whole:
    mov     dword [rbx + h3rd.state], H3S_HEAD
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_FRAME
    mov     [r12 + httpasm_h3_event.type], rcx
    mov     [r12 + httpasm_h3_event.value], rax
    jmp     .taken

.push_id:
    ; PUSH_PROMISE's push ID; the field section, the rest of the payload, follows as PAYLOAD.
    mov     ecx, 1
    call    h3_payload_gather
    jc      .cut
    mov     dword [rbx + h3rd.state], H3S_PASS
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_FRAME
    mov     qword [r12 + httpasm_h3_event.type], HTTPASM_H3_FRAME_PUSH_PROMISE
    mov     [r12 + httpasm_h3_event.id], rax
    mov     rax, [rbx + h3rd.left]
    mov     [r12 + httpasm_h3_event.value], rax ; the field section's length
    jmp     .taken

.cut:
    ; A payload's varints not whole (h3_payload_gather): the input ended first - every octet taken, the rest comes with
    ; more - or the payload did, inside its fields (RFC9114-7.1-5#2).
    cmp     qword [rbx + h3rd.left], 0
    jne     .taken
.frame_error:
    mov     eax, HTTPASM_H3_FRAME_ERROR
    jmp     .error

.stream_type:
    ; A unidirectional stream's type, read before anything of the stream is dropped (RFC9114-6.2-8).
    mov     r13, r15
    mov     ecx, 1
    call    h3_gather
    jc      .taken                          ; cut: held
    mov     [rbx + h3rd.type], rax
    cmp     rax, HTTPASM_H3_STREAM_QPACK_DECODER
    ja      .unknown_stream
    cmp     eax, HTTPASM_H3_STREAM_PUSH
    je      .push_stream
    jb      .control_stream
    mov     dword [rbx + h3rd.state], H3S_RAW ; QPACK's encoder or decoder stream: instructions, not frames
    jmp     .stream_event
.control_stream:
    and     dword [rbx + h3rd.kind], HTTPASM_H3_READ_FROM_SERVER
    or      dword [rbx + h3rd.kind], H3K_CONTROL
    mov     dword [rbx + h3rd.state], H3S_HEAD ; its frames, SETTINGS first
    jmp     .stream_event
.push_stream:
    test    dword [rbx + h3rd.kind], HTTPASM_H3_READ_FROM_SERVER
    jz      .creation_error                 ; only a server pushes (RFC9114-6.2.2-3)
    mov     dword [rbx + h3rd.state], H3S_STREAM_PUSH
    jmp     .next                           ; its push ID, reported with the type
.unknown_stream:
    mov     dword [rbx + h3rd.state], H3S_DISCARD ; not a connection error (RFC9114-6.2-7#3): the caller may stop
                                            ; reading it (RFC9114-6.2-7#2), or go on giving octets to drop
.stream_event:
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_STREAM
    mov     rax, [rbx + h3rd.type]
    mov     [r12 + httpasm_h3_event.type], rax
    jmp     .taken

.stream_push:
    ; A push stream's push ID (6.2.2), then its frames.
    mov     r13, r15
    mov     ecx, 1
    call    h3_gather
    jc      .taken
    mov     dword [rbx + h3rd.kind], HTTPASM_H3_READ_FROM_SERVER | H3K_PUSH
    mov     dword [rbx + h3rd.state], H3S_HEAD
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_STREAM
    mov     qword [r12 + httpasm_h3_event.type], HTTPASM_H3_STREAM_PUSH
    mov     [r12 + httpasm_h3_event.id], rax
    jmp     .taken

.raw:
    ; A QPACK stream's octets: all of them, in place, for the QPACK decoder or encoder to take.
    mov     rax, r15
    sub     rax, r14
    jz      .taken
    mov     dword [r12 + httpasm_h3_event.event], HTTPASM_H3_EVENT_PAYLOAD
    mov     rcx, [rbx + h3rd.type]
    mov     [r12 + httpasm_h3_event.type], rcx
    mov     [r12 + httpasm_h3_event.data], r14
    mov     [r12 + httpasm_h3_event.size], rax
    mov     r14, r15
    jmp     .taken

.discard:
    mov     r14, r15                        ; a stream of an unknown type: every octet taken, none reported
    jmp     .taken

.missing_settings:
    mov     eax, HTTPASM_H3_MISSING_SETTINGS
    jmp     .error
.settings_error:
    mov     eax, HTTPASM_H3_SETTINGS_ERROR
    jmp     .error
.id_error:
    mov     eax, HTTPASM_H3_ID_ERROR
    jmp     .error
.creation_error:
    mov     eax, HTTPASM_H3_STREAM_CREATION_ERROR
.error:
    ; A connection error: kept, so every later call (and httpasm_h3_reader_end) reports it again.
    mov     dword [rbx + h3rd.state], H3S_BROKEN
    mov     [rbx + h3rd.left], rax
    neg     rax
    jmp     .out
.taken:
    ; The event (NONE unless one was set), and the octets taken.
    mov     rax, r14
    sub     rax, rbp
.out:
    add     rsp, RD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_h3_reader_end(const httpasm_h3_reader *reader)
;   The stream ended cleanly (its FIN) after every octet before it was given to httpasm_h3_read: 0 when that is no
;   error - between frames, or at the end of a frame whose END was not collected yet; a unidirectional stream before
;   its header is whole (RFC9114-6.2-10) or of a type discarded - or the connection error: -HTTPASM_H3_FRAME_ERROR
;   inside a frame (RFC9114-7.1-6), -HTTPASM_H3_CLOSED_CRITICAL_STREAM for the control stream or a QPACK stream
;   (RFC9114-6.2.1-2#6, RFC9204-4.2-4#3), or the error httpasm_h3_read already reported. Changes nothing.
;   A leaf: clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
global httpasm_h3_reader_end:function (httpasm_h3_reader_end.end - httpasm_h3_reader_end)
align 16
httpasm_h3_reader_end:
    mov     ecx, [rdi + h3rd.state]
    cmp     ecx, H3S_BROKEN
    je      .broken
    cmp     ecx, H3S_STREAM_TYPE
    jae     .unidirectional                 ; STREAM_TYPE, STREAM_PUSH, RAW, DISCARD
    movzx   eax, byte [rdi + h3rd.kind]
    cmp     eax, H3K_CONTROL
    je      .critical                       ; whatever state its frames were in
    cmp     ecx, H3S_HEAD
    je      .between
    cmp     ecx, H3S_PASS
    jne     .truncated                      ; SKIP, VALUE, PUSH_ID: a payload still to come
    cmp     qword [rdi + h3rd.left], 0
    jne     .truncated
    xor     eax, eax                        ; a payload whole, its END not collected
    ret
.between:
    cmp     dword [rdi + h3rd.held], 0
    jne     .truncated                      ; a header cut short
    xor     eax, eax
    ret
.unidirectional:
    cmp     ecx, H3S_RAW
    je      .critical
    xor     eax, eax                        ; no header yet (closed or not: no error), or a discarded type
    ret
.critical:
    mov     eax, -HTTPASM_H3_CLOSED_CRITICAL_STREAM
    ret
.truncated:
    mov     eax, -HTTPASM_H3_FRAME_ERROR
    ret
.broken:
    mov     eax, [rdi + h3rd.left]
    neg     eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_h3_write_head(uint8_t *out, size_t cap, uint64_t type, uint64_t length)
;   Writes the header of a frame whose payload is opaque octets the caller sends after it: DATA, HEADERS, or a type
;   RFC 9114 does not define (an extension's, or a reserved one, 0x1f * N + 0x21, which it MAY send anywhere:
;   RFC9114-7.2.8-1#1). Returns its octets (2 to 16); 0 for any other type - the control frames have their own
;   writers, and HTTP/2's reserved types are never sent (RFC9114-7.2.8-3#1) - for a type or length past 2^62 - 1, or
;   when it does not fit (out's octets then unspecified). In: rdi, rsi, rdx, rcx. Clobbers rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global httpasm_h3_write_head:function (httpasm_h3_write_head.end - httpasm_h3_write_head)
align 16
httpasm_h3_write_head:
    cmp     rdx, 16
    jae     .typed                          ; an extension's (2^62 and past are refused by the writer below)
    mov     eax, H3_WRITE_HEAD_TYPES
    bt      eax, edx
    jnc     .refused
.typed:
    push    r13
    lea     r13, [rdi + rsi]                ; the end
    mov     r8, rdi                         ; the start
    mov     r9, rcx                         ; the length (the writer clobbers rcx and rdx)
    mov     rax, rdx
    call    ha_quic_varint_put
    jc      .cut
    mov     rax, r9
    call    ha_quic_varint_put
    jc      .cut
    pop     r13
    mov     rax, rdi
    sub     rax, r8
    ret
.cut:
    pop     r13
.refused:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_h3_write_value(uint8_t *out, size_t cap, uint64_t type, uint64_t value)
;   Writes a frame whose payload is one varint: CANCEL_PUSH (a push ID), GOAWAY (a stream or push ID) or MAX_PUSH_ID
;   (a push ID); its Length is the value's shortest encoding's, so the payload holds exactly its field (7.1-5).
;   Returns its octets (3 to 10); 0 for another type, a value past 2^62 - 1, or when it does not fit (nothing written
;   then). In: rdi, rsi, rdx, rcx. Clobbers rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global httpasm_h3_write_value:function (httpasm_h3_write_value.end - httpasm_h3_write_value)
align 16
httpasm_h3_write_value:
    cmp     rdx, HTTPASM_H3_FRAME_CANCEL_PUSH
    je      .typed
    cmp     rdx, HTTPASM_H3_FRAME_GOAWAY
    je      .typed
    cmp     rdx, HTTPASM_H3_FRAME_MAX_PUSH_ID
    jne     .refused
.typed:
    ; The value first, after the two octets its type and length take (each below 64: one octet), so its length is
    ; known when it is written - and nothing is written unless it fits. A cap below 3 needs no test of its own: the
    ; varint writer refuses a cursor at or past the end (cap 2, and cap 0 or 1, where out + 2 lies past it).
    push    r13
    lea     r13, [rdi + rsi]
    mov     r8, rdi
    add     rdi, 2
    mov     r9, rdx                         ; the type
    mov     rax, rcx
    call    ha_quic_varint_put
    pop     r13
    jc      .refused
    mov     rax, rdi
    sub     rax, r8                         ; the frame's octets
    lea     ecx, [rax - 2]                  ; the value's: 1, 2, 4 or 8
    mov     [r8], r9b
    mov     [r8 + 1], cl
    ret
.refused:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_h3_write_promise(uint8_t *out, size_t cap, uint64_t push_id, uint64_t section_length)
;   Writes a PUSH_PROMISE frame's head - type, Length (the push ID's octets and the field section's), the push ID -
;   for a field section of section_length octets the caller sends right after it. Returns the head's octets (3 to 17);
;   0 when push_id or the payload's length passes 2^62 - 1, or when it does not fit (out's octets then unspecified).
;   In: rdi, rsi, rdx, rcx. Clobbers rcx, rdx, rdi, r8-r11.
; -----------------------------------------------------------------------------
global httpasm_h3_write_promise:function (httpasm_h3_write_promise.end - httpasm_h3_write_promise)
align 16
httpasm_h3_write_promise:
    mov     rax, rcx
    shr     rax, 62
    jnz     .refused                        ; a section no Length holds (and the sum below cannot wrap)
    push    r13
    lea     r13, [rdi + rsi]
    mov     r8, rdi                         ; the start
    mov     r9, rdx                         ; the push ID
    mov     r10, rcx                        ; the section's length
    mov     rdi, rdx
    call    httpasm_quic_varint_size        ; 0 for a push ID past 2^62 - 1, whose own write below refuses it
    lea     r11, [rax + r10]                ; the payload's length (the writer refuses one past 2^62 - 1)
    mov     rdi, r8
    mov     eax, HTTPASM_H3_FRAME_PUSH_PROMISE
    call    ha_quic_varint_put
    jc      .cut
    mov     rax, r11
    call    ha_quic_varint_put
    jc      .cut
    mov     rax, r9
    call    ha_quic_varint_put
    jc      .cut
    pop     r13
    mov     rax, rdi
    sub     rax, r8
    ret
.cut:
    pop     r13
.refused:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_h3_write_settings(uint8_t *out, size_t cap, const httpasm_h3_setting *settings, uint32_t count)
;   Writes a SETTINGS frame holding the count settings, in order. Returns its octets; 0 - nothing written - for an
;   identifier of HTTP/2's (0x00, 0x02-0x05: RFC9114-7.2.4.1-5#1) or one given twice (RFC9114-7.2.4-6#1), an
;   identifier or value past 2^62 - 1, more than HTTPASM_H3_SETTINGS_MAX settings, or a frame that does not fit. An
;   endpoint SHOULD send a reserved setting (0x1f * N + 0x21) among its own (RFC9114-7.2.4.1-3#1): the caller's to
;   choose, and this writer's to send like any other. In: rdi, rsi, rdx, ecx. Clobbers rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global httpasm_h3_write_settings:function (httpasm_h3_write_settings.end - httpasm_h3_write_settings)
align 16
httpasm_h3_write_settings:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; six pushes + 8: aligned for the calls
    mov     rbx, rdx                        ; the settings
    mov     r12d, ecx                       ; their count
    mov     r14, rdi                        ; out
    mov     r15, rsi                        ; cap
    cmp     r12d, HTTPASM_H3_SETTINGS_MAX
    ja      .refused
    ; Every setting checked and measured before an octet is written.
    xor     ebp, ebp                        ; the setting
    xor     r13d, r13d                      ; the payload's length
.measure:
    cmp     ebp, r12d
    jae     .measured
    mov     rax, rbp
    shl     rax, 4                          ; httpasm_h3_setting_size
    mov     rdi, [rbx + rax + httpasm_h3_setting.id]
    cmp     rdi, 5
    ja      .unique_check
    cmp     edi, HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    jne     .refused                        ; 0x00, 0x02-0x05: HTTP/2's, never sent
.unique_check:
    xor     ecx, ecx                        ; every earlier setting's identifier differs
.earlier:
    cmp     ecx, ebp
    jae     .unique
    mov     rdx, rcx
    shl     rdx, 4
    cmp     rdi, [rbx + rdx + httpasm_h3_setting.id]
    je      .refused
    inc     ecx
    jmp     .earlier
.unique:
    call    httpasm_quic_varint_size        ; the identifier's octets: 0 past 2^62 - 1
    test    eax, eax
    jz      .refused
    add     r13, rax
    mov     rax, rbp
    shl     rax, 4
    mov     rdi, [rbx + rax + httpasm_h3_setting.value]
    call    httpasm_quic_varint_size
    test    eax, eax
    jz      .refused
    add     r13, rax
    inc     ebp
    jmp     .measure
.measured:
    ; The frame's octets: the type (one), Length (one up to 63, else two: the payload is 64 * 16 = 1,024 octets at
    ; most) and the payload - checked against cap before anything is written, so every write below fits.
    mov     eax, 2
    cmp     r13, 63
    jbe     .sized
    mov     eax, 3
.sized:
    add     rax, r13
    cmp     r15, rax
    jb      .refused
    mov     rbp, r13                        ; the payload's length
    lea     r13, [r14 + r15]                ; the end
    mov     rdi, r14
    mov     eax, HTTPASM_H3_FRAME_SETTINGS
    call    ha_quic_varint_put
    mov     rax, rbp
    call    ha_quic_varint_put
    xor     ebp, ebp
.pair:
    cmp     ebp, r12d
    jae     .written
    mov     r15, rbp
    shl     r15, 4                          ; the setting's offset (cap is no longer needed)
    mov     rax, [rbx + r15 + httpasm_h3_setting.id]
    call    ha_quic_varint_put
    mov     rax, [rbx + r15 + httpasm_h3_setting.value]
    call    ha_quic_varint_put
    inc     ebp
    jmp     .pair
.written:
    mov     rax, rdi
    sub     rax, r14
    jmp     .out
.refused:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
