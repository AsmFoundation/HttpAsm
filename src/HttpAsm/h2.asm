; =============================================================================
; h2.asm - the driver's HTTP/2 engine (RFC 9113): h2c with prior knowledge on a connection whose
; first octets are the client preface. Frames are parsed in place from the connection's input;
; responses are framed into its output; the handler sees the same exchange as with HTTP/1.1.
;
; Streams are independent: each has its own request, body, exchange and flow-control windows,
; and a deferred stream holds up nothing else. A request goes to the handler once it ended
; (END_STREAM), with its whole body (and trailers); the body is bounded by max_body (413).
;
; The protocol's rules, by section (h2spec's 146 cases exercise them):
;   3.4    the client preface, then a SETTINGS frame first;
;   4.1/2  frame header, sizes (FRAME_SIZE_ERROR past SETTINGS_MAX_FRAME_SIZE), unknown types
;          ignored, the reserved bit masked;
;   4.3    field blocks: HEADERS then CONTINUATIONs of the same stream and nothing in between;
;          every block decoded, even a refused stream's, so HPACK stays in step;
;   5.1    stream states: idle, open, half-closed, closed; a closed stream is remembered with
;          how it closed (normal end: connection error STREAM_CLOSED; peer reset: stream error;
;          this side's reset: frames in flight ignored); 5.1.1 ids odd and increasing; 5.1.2
;          SETTINGS_MAX_CONCURRENT_STREAMS (REFUSED_STREAM beyond);
;   5.3    a stream depending on itself is a stream error;
;   5.4    connection errors write GOAWAY and close; stream errors write RST_STREAM;
;   6.8    every close is preceded by a GOAWAY: an error's, or NO_ERROR with the last stream the
;          peer opened (ha_h2_goodbye: the idle timeout, a stop, the peer's own GOAWAY); a
;          graceful stop first says GOAWAY with 2^31 - 1 while streams finish (ha_h2_notice);
;   6.x    every frame type's fields, lengths, stream-0 rules and padding;
;   6.9    flow control both ways, windows signed (a SETTINGS change can make them negative),
;          2^31 - 1 the most; a response's body waits for window and resumes on WINDOW_UPDATE and
;          on SETTINGS_INITIAL_WINDOW_SIZE changes;
;   8.1    a request ends with END_STREAM; trailers end it too; content-length must equal the
;          DATA; a response before the request's end is followed by RST_STREAM(NO_ERROR);
;   8.2/8.3 field and pseudo-field rules (the core's httpasm_h2_request), cookies joined
;          (8.2.3), connection-specific fields refused in responses as well; a malformed
;          request head gets 400 and then RST_STREAM(PROTOCOL_ERROR) (h2_bad_request);
;   8.4    a client's PUSH_PROMISE is a PROTOCOL_ERROR.
; Hardening (the published floods, RFC 9113 10.5):
;   - resets: past HA_H2_RESET_FLOOR, more than one reset for every two streams opened is
;     ENHANCE_YOUR_CALM (h2_count_reset), whether the peer sends them (CVE-2023-44487, rapid
;     reset) or provokes this side's (CVE-2025-8671, "MadeYouReset": h2_peer_stream_error);
;   - glitches: PRIORITY, empty DATA without END_STREAM, unknown frame types, refusals and
;     every stream error the peer causes spend a token bucket (h2_glitch: 10,000 at once, 330
;     a second, nghttp2's defaults); spent, ENHANCE_YOUR_CALM (CVE-2019-9513, 9514, 9518);
;   - field blocks are bounded in octets and CONTINUATION frames (CVE-2024-27316), and HPACK
;     past the limits only measures (the core's decoder: no HPACK bomb);
;   - no frame costs more than its size and the active streams once: SETTINGS applies a frame's
;     net window change in one walk (h2_settings), which counts as a glitch, and one more for every 128 of them; a WINDOW_UPDATE looks at
;     the streams that it lets go and at no other (h2_waits), and a stream is found
;     by four ids per compare, or where there are many by an index (h2_slot);
;   - output past HA_OUTPUT_HIGH stops the input (the same back-pressure as HTTP/1.1), so a
;     peer that does not read cannot make PING, SETTINGS or reset answers pile up
;     (CVE-2019-9512, 9514, 9515);
;   - a client is waited for only so long, for each stream by itself: its content, its window, a field block that began, a sign of life (ha_h2_expire).
;
; (2027-01-02) An answer may come in parts (httpasm_exchange_part, parts.asm; ha_h2_part here): HEADERS first, then what each part brings, as the windows and the socket let it go, and END_STREAM with the last
; of it, or with the trailers. What waits is a chain of loans, each part's its own.
;
; Memory: the connection's state (this file's h2, with both HPACK tables) is one block; each
; stream is one block plus its request's fields (one block), trailers, body and pending output.
; Field blocks decode into the worker's scratch first and are copied to the stream before any
; handler runs, because the decoder's output must outlive the input buffer.
;
; Registers in the frame handlers: rbx = conn, r12 = its h2 state. Every function keeps rbx,
; rbp and r12-r15 (System V), so the handlers and the handler's calls back (respond) can nest.
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"
%include "internal/keep.inc"                ; (M4 step 7c) h2_keep_head and h2_keep_tail: one text with HTTP/3's
extern ha_notify_worker                     ; server.asm: (rdi = worker) (M4 step 8) a posted promise's wake


section .rodata
s_preface:          db "PRI * HTTP/2.0", 13, 10, 13, 10, "SM", 13, 10, 13, 10
s_stop_ping:        db "HAstop!", 0 ; the graceful stop's PING payload (8 octets): its ACK
                                    ; is the round trip ha_h2_notice waits for
s_alive_ping:       db "HAalive", 0 ; and that of the PING behind a long silence (ha_h2_expire)
s_status:           db ":status"
s_date:             db "date"
s_content_length:   db "content-length"
s_alt_svc:          db "alt-svc"        ; (M4 step 7d) the server's HTTP/3 advertisement (ha_h2_respond)
s_content_type:     db "content-type"   ; the server's own answers explain themselves in
s_text_plain:       db "text/plain"     ; plain text (h2_error_response)

section .text

; H2_CLOCK reg, scratch: the connection's own time, by which its streams' clocks run (h2stream.moved_since, h2.block_since): its worker's, without how long the socket was full,
; for nothing is read from the client then. It stands still as long as that lasts.
;   In: rbx = conn (conn.h2 set). Out: reg = ms, of which only differences say anything, and scratch = conn.h2. Clobbers the flags.
%macro H2_CLOCK 2
    mov     %2, [rbx + conn.worker]
    mov     %1, [%2 + worker.clients_ms]
    mov     %2, [rbx + conn.h2]
    cmp     qword [%2 + h2.still], 0
    cmovne  %1, [%2 + h2.still]
    sub     %1, [%2 + h2.stood]
%endmacro

; H2_GOING reg, stream: the loan that the stream's next frame is made of: the one that it has, and of an answer in parts the first one of the chain that was not planned whole (xflow.first).
;   Clobbers the flags.
%macro H2_GOING 2
    mov     %1, [%2 + h2stream.loan]
    test    dword [%2 + h2stream.flags], HSF_PARTS
    jz      %%whole
    mov     %1, [%2 + h2stream.exchange + exchange.flow]
    mov     %1, [%1 + xflow.first]
%%whole:
%endmacro

; -----------------------------------------------------------------------------
; ha_h2_detect: whether a connection's first octets are HTTP/2's client preface (RFC 9113 3.4).
;   In: rdi = conn (input non-empty). Out: eax = 1 (the whole preface), 0 (not HTTP/2), -1 (a
;   prefix of it so far: wait), 2 (an invalid preface: its first line "PRI * HTTP/2.0" came
;   whole, so the client speaks HTTP/2, but what follows is not the preface's end; a
;   connection error PROTOCOL_ERROR whose GOAWAY may be omitted, RFC9113-3.4-9: the caller
;   closes without a word, where HTTP/1.1 would have answered its 505).
;   Clobbers rcx, rdx, rsi, r8 and the flags.
; -----------------------------------------------------------------------------
global ha_h2_detect:function hidden (ha_h2_detect.end - ha_h2_detect)
align 16
ha_h2_detect:
    mov     rsi, [rdi + conn.rbuf]
    mov     rcx, [rdi + conn.rlen]
    mov     r8d, H2_PREFACE_LENGTH
    cmp     rcx, r8
    cmova   rcx, r8                         ; compare what has arrived, up to 24 octets
    lea     rdx, [rel s_preface]
    xor     r8d, r8d
.octet:
    movzx   eax, byte [rsi + r8]
    cmp     al, [rdx + r8]
    jne     .not_h2
    inc     r8
    cmp     r8, rcx
    jb      .octet
    mov     eax, -1
    cmp     rcx, H2_PREFACE_LENGTH
    jb      .out
    mov     eax, 1
.out:
    ret
.not_h2:
    xor     eax, eax
    cmp     r8, H2_PREFACE_LINE             ; the mismatch's offset: past "PRI * HTTP/2.0\r\n"?
    jb      .other
    mov     eax, 2                          ; an HTTP/2 client with a broken preface
.other:
    ret
.end:

; -----------------------------------------------------------------------------
; h2_frame_header: writes a frame header (RFC 9113 4.1) at rdi.
;   In: rdi = where, esi = payload length, edx = type, ecx = flags, r8d = stream id.
;   Clobbers rax and the flags.
; -----------------------------------------------------------------------------
align 16
h2_frame_header:
    mov     eax, esi
    shr     eax, 16
    mov     [rdi], al
    mov     eax, esi
    shr     eax, 8
    mov     [rdi + 1], al
    mov     [rdi + 2], sil
    mov     [rdi + 3], dl
    mov     [rdi + 4], cl
    mov     eax, r8d
    bswap   eax
    mov     [rdi + 5], eax
    ret

; -----------------------------------------------------------------------------
; h2_frame: appends one whole frame (header and payload) to the connection's output.
;   In: rbx = conn, edi = type, esi = flags, edx = stream id, rcx = payload, r8 = its length.
;   Out: eax = 0, or -ENOMEM. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
F_TYPE      equ 0
F_FLAGS     equ 4
F_STREAM    equ 8
F_PAYLOAD   equ 16
F_LENGTH    equ 24
F_FRAME     equ 40      ; entered at 8 past 16: 40 more leaves rsp aligned

align 16
h2_frame:
    sub     rsp, F_FRAME
    mov     [rsp + F_TYPE], edi
    mov     [rsp + F_FLAGS], esi
    mov     [rsp + F_STREAM], edx
    mov     [rsp + F_PAYLOAD], rcx
    mov     [rsp + F_LENGTH], r8
    mov     rdi, rbx
    lea     rsi, [r8 + H2_FRAME_HEADER]
    call    ha_output_reserve               ; the whole frame first: pointers into the output
    test    eax, eax                        ; are stale after a reserve
    jnz     .out
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    mov     esi, [rsp + F_LENGTH]
    mov     edx, [rsp + F_TYPE]
    mov     ecx, [rsp + F_FLAGS]
    mov     r8d, [rsp + F_STREAM]
    call    h2_frame_header
    add     rdi, H2_FRAME_HEADER
    mov     rsi, [rsp + F_PAYLOAD]
    mov     rcx, [rsp + F_LENGTH]
    COPY_OCTETS                             ; empty for every SETTINGS ACK
    mov     rax, [rsp + F_LENGTH]
    add     rax, H2_FRAME_HEADER
    add     [rbx + conn.wlen], rax
    xor     eax, eax
.out:
    add     rsp, F_FRAME
    ret

; -----------------------------------------------------------------------------
; h2_frame_sure: h2_frame, for a frame whose room in the output is there already (h2_answer_room): it asks for none and cannot
; fail. An answer's frames go this way: asking for each once more would cost the answer what h2_answer_room does.
;   In: as h2_frame, the payload not empty. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_frame_sure:
    mov     r9, rcx                         ; the payload
    mov     r10, r8                         ; its length
    mov     ecx, esi
    mov     r8d, edx
    mov     edx, edi
    mov     esi, r10d
    mov     rdi, [rbx + conn.wbuf]
    add     rdi, [rbx + conn.wlen]
    lea     rax, [r10 + H2_FRAME_HEADER]
    add     [rbx + conn.wlen], rax
    call    h2_frame_header                 ; (it keeps all but rax)
    add     rdi, H2_FRAME_HEADER
    mov     rsi, r9
    mov     rcx, r10
    rep     movsb
    ret

; -----------------------------------------------------------------------------
; h2_control_frame: h2_frame, for a frame the peer must hear: an RST_STREAM, a WINDOW_UPDATE, the ACK of its SETTINGS or its
; PING. Without memory for one the connection ends (h2_connection_error, INTERNAL_ERROR). This side has acted on what the frame
; says - the stream is closed, the window counted as given back, the settings are in force -, so a peer that never hears it
; waits for good: for the answer of a stream that was reset, for room to send more of its content. (Until 2026-12-26 it did, to
; the idle timeout.)
;   In: as h2_frame, and r12 = h2. Out: eax = 0, or -ENOMEM (the connection closes once its output is sent). Clobbers every
;   caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_control_frame:
    sub     rsp, 8                          ; aligned for the calls
    call    h2_frame
    test    eax, eax
    jnz     .lost
    add     rsp, 8
    ret
.lost:
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error             ; (its GOAWAY goes if there is memory again)
    mov     eax, -ENOMEM
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_u32_frame: a frame whose payload is one big-endian 32-bit value (RST_STREAM, WINDOW_UPDATE).
;   In: rbx = conn, r12 = h2, edi = type, edx = stream id, esi = the value. Out: eax = 0, or -ENOMEM (h2_control_frame's:
;   the connection ends). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_u32_frame:
    sub     rsp, 24
    bswap   esi
    mov     [rsp], esi
    xor     esi, esi
    mov     rcx, rsp
    mov     r8d, 4
    call    h2_control_frame
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; h2_answer_room: room in the output for a field block of at most rdi octets and rsi octets of content behind it, in all the
; frames that carry them: HEADERS and CONTINUATIONs, then DATA, each as large as the peer takes, which is H2_MIN_FRAME_SIZE
; (2^14) octets at least (RFC 9113 6.5.2). Each of them is h2_frame_sure's then.
;   Asked for before the block is encoded, always: the encoder's table moves with every block (RFC 7541 2.2), so a block encoded
; and not sent leaves it ahead of the client's, and the client reads every later answer of the connection wrong - another
; answer's field in the place of its own, with no error to tell it.
;   In: rbx = conn, rdi = the block's bound, rsi = the content's octets that go now (0: none). Out: eax = 0, or -ENOMEM (nothing
;   changed). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_answer_room:
    mov     rax, rdi
    shr     rax, 14
    mov     rcx, rsi
    shr     rcx, 14
    lea     rax, [rax + rcx + 2]            ; the frames at most: one more than the whole ones, for each of the two
    imul    rax, rax, H2_FRAME_HEADER
    add     rsi, rdi
    add     rsi, rax
    mov     rdi, rbx
    jmp     ha_output_reserve               ; (a tail call)

; -----------------------------------------------------------------------------
; h2_goes_now: how much of a stream's content can go: as much as there is, as far as both send windows allow (RFC 9113 6.9.1).
; h2_send_out sends just so many octets, unless a window changes first.
;   In: r12 = h2, rdi = stream, rax = what is left of its content. Out: rsi = the octets that go. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
h2_goes_now:
    mov     rsi, [r12 + h2.send_window]
    cmp     rsi, [rdi + h2stream.send_window]
    cmovg   rsi, [rdi + h2stream.send_window]
    xor     ecx, ecx
    test    rsi, rsi
    cmovs   rsi, rcx                        ; a SETTINGS may have left the stream's below 0 (RFC 9113 6.9.2)
    cmp     rsi, rax
    cmova   rsi, rax
    ret

; -----------------------------------------------------------------------------
; h2_connection_error: GOAWAY with the error and the last stream the peer opened, then the
; connection closes once the output is sent (RFC 9113 5.4.1). Input is ignored from now on.
;   In: rbx = conn, r12 = h2 (H2_STATE_KEPT's will do), edi = the error code. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_connection_error:
    test    dword [r12 + h2.flags], H2F_CLOSING
    jnz     .out                            ; one GOAWAY is enough
    or      dword [r12 + h2.flags], H2F_CLOSING
    and     dword [rbx + conn.flags], ~C_H2_LOANS   ; (nothing of an answer goes behind it)
    sub     rsp, 24
    mov     eax, [r12 + h2.last_stream]
    bswap   eax
    mov     [rsp], eax
    bswap   edi
    mov     [rsp + 4], edi
    mov     edi, H2_GOAWAY
    xor     esi, esi
    xor     edx, edx
    mov     rcx, rsp
    mov     r8d, 8
    call    h2_frame
    add     rsp, 24
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
.out:
    ret

; -----------------------------------------------------------------------------
; ha_h2_renegotiation: (M3 step 9d) the TLS layer refused a renegotiation on a connection whose
; ALPN chose h2 (tls.asm: a TLS 1.2 ClientHello after the handshake, which the engine answered
; with its warning no_renegotiation). RFC 9113 9.2.1 makes it a connection error of type
; PROTOCOL_ERROR: once HTTP/2 began (the client's preface came: conn.h2), GOAWAY with it and the
; last stream the peer opened, input ignored from now on and the connection closing once the
; output is sent (h2_connection_error: once per connection - an earlier connection error's
; GOAWAY stands); before it began nothing may precede the server's SETTINGS (RFC 9113 3.4), so
; the connection closes with nothing said in HTTP/2 (C_CLOSE_AFTER: ha_tls_flush sends the
; warning, then close_notify, then the FIN). Requests already read wait no more: the closing
; connection answers none (C_CLOSE_AFTER stops ha_conn_process).
;   In: rdi = conn (with its TLS layer). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_renegotiation:function hidden (ha_h2_renegotiation.end - ha_h2_renegotiation)
align 16
ha_h2_renegotiation:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the call below
    mov     rbx, rdi
    H2_STATE_KEPT r12, rbx
    jz      .unspoken
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error             ; (its C_CLOSE_AFTER closes the connection after it)
    jmp     .out
.unspoken:
    or      dword [rbx + conn.flags], C_CLOSE_AFTER
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; h2_goaway_frame: appends a GOAWAY (RFC 9113 6.8) with a last stream id and an error code, and
; no debug data (RFC9113-6.8-21#1 allows some; this side has nothing to say in it). Used by the
; closing paths that are not connection errors: the goodbye before a close, a graceful stop's
; notice.
;   In: rbx = conn, edi = the last stream id, esi = the error code. Out: eax = 0, or -ENOMEM
;   (nothing written). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_goaway_frame:
    sub     rsp, 24                         ; entered at 8 past 16: 24 more leaves rsp aligned
    bswap   edi
    mov     [rsp], edi                      ; Last-Stream-ID (the reserved bit is 0: ids < 2^31)
    bswap   esi
    mov     [rsp + 4], esi                  ; Error Code
    mov     edi, H2_GOAWAY
    xor     esi, esi                        ; GOAWAY defines no flags
    xor     edx, edx                        ; and always goes on stream 0
    mov     rcx, rsp
    mov     r8d, 8
    call    h2_frame
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; ha_h2_goodbye: the connection is about to close. Unless its final GOAWAY went out already (a
; connection error, or an earlier goodbye), GOAWAY(NO_ERROR) with the last stream the peer
; opened is appended, so the client learns which of its requests this side may have acted on
; and which it can safely retry elsewhere (RFC9113-6.8-5, 9.1-5, 5.4.1-4#2: a GOAWAY before
; every close). Then one non-blocking send of whatever the output still holds, the GOAWAY last.
; Best effort, on purpose: the descriptor closes right after this returns, whatever the send
; did; a full socket or a peer already gone loses the GOAWAY, which costs the client nothing a
; bare close would not have. Over TLS the output is plaintext: nothing of it goes from here (ha_tls_goodbye, which ha_conn_close
; calls next, seals it and sends that; or ha_tls_flush, which asks for the GOAWAY alone, before its close_notify).
;   Footgun: call it while the descriptor is still open and before ha_h2_free (it reads the
;   state's last stream); after a shutdown(SHUT_WR) the send just fails, harmlessly.
;   In: rdi = conn (one that speaks no HTTP/2: nothing happens). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_goodbye:function hidden (ha_h2_goodbye.end - ha_h2_goodbye)
align 16
ha_h2_goodbye:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls below
    mov     rbx, rdi
    H2_STATE_KEPT r12, rbx
    jz      .out
    test    dword [r12 + h2.flags], H2F_CLOSING
    jnz     .out                            ; the final GOAWAY was written before (and flushed)
    or      dword [r12 + h2.flags], H2F_CLOSING
    and     dword [rbx + conn.flags], ~C_H2_LOANS   ; (nor here, where an answer may still be under way: ha_tls_goodbye would seal more of it)
    mov     edi, [r12 + h2.last_stream]
    mov     esi, H2_NO_ERROR
    call    h2_goaway_frame
    test    eax, eax
    jnz     .out                            ; no memory for it: the close goes ahead without
    cmp     qword [rbx + conn.tls], 0
    jne     .out                            ; HTTPS: only as records
    ; io_uring: a SEND submitted in this batch, whose completion is not handled yet, has sent
    ; octets this side still counts as unsent; sending from wsent would repeat them, so the
    ; GOAWAY is given up instead (a SEND only queued is fine: closing drops it unsubmitted).
    test    dword [rbx + conn.uflags], U_SEND
    jnz     .out
    mov     edi, [rbx + conn.fd]
    mov     rsi, [rbx + conn.wbuf]
    add     rsi, [rbx + conn.wsent]         ; the unsent output, the GOAWAY at its end
    mov     rdx, [rbx + conn.wlen]
    sub     rdx, [rbx + conn.wsent]
    mov     r10d, MSG_NOSIGNAL              ; a gone peer is an error code, not a SIGPIPE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto                 ; the socket is non-blocking: a full one returns at once
    syscall                                 ; whatever it returns: the descriptor closes next
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_notice: a graceful stop began. GOAWAY(NO_ERROR) with the last stream id 2^31 - 1 tells
; the client to open no more streams, while every stream already on its way is still served
; (RFC9113-6.8-18#1); a PING follows it, and its ACK (h2_ping: H2F_NOTICE_ACKED) proves the
; client has seen the notice, so everything it sent before has arrived: RFC 9113 6.8's "at
; least one round-trip time" for in-flight streams, measured instead of guessed. The final
; GOAWAY, with the real last stream id, goes out when the connection closes once idle and
; acknowledged (close_idle, ha_h2_goodbye; RFC9113-6.8-18#2), so no request is lost between the
; two. Every HTTP/2 connection gets it, idle ones included: closing an idle one at once lost a
; request already on its way (Http2FrameTests.ShutsDownGracefully failed that way under the
; slower coverage build, 2026-11-26). Once per connection; nothing after a connection error. The
; output is flushed at once (the stop has no other reason to write). A folded state (fold.asm) stays so: that the notice was said is noted
; in the copy, and the PING's ACK unfolds it.
;   In: rdi = conn (one that speaks no HTTP/2: nothing happens). Out: eax = 0, or 1 when the flush closed
;   the connection (a failed send). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_notice:function hidden (ha_h2_notice.end - ha_h2_notice)
align 16
ha_h2_notice:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls below
    mov     rbx, rdi
    xor     eax, eax
    H2_STATE_KEPT r12, rbx
    jz      .out
    test    dword [r12 + h2.flags], H2F_CLOSING | H2F_NOTICE
    jnz     .out                            ; said already, or closing anyway
    or      dword [r12 + h2.flags], H2F_NOTICE
    mov     edi, 0x7FFFFFFF                 ; 2^31 - 1: every stream id is still "may be served"
    mov     esi, H2_NO_ERROR
    call    h2_goaway_frame
    test    eax, eax
    jnz     .unsent                         ; no memory: the stop goes on without the notice
    mov     edi, H2_PING                    ; the round trip's probe, after the GOAWAY
    xor     esi, esi
    xor     edx, edx
    lea     rcx, [rel s_stop_ping]
    mov     r8d, 8
    call    h2_frame
    test    eax, eax
    jnz     .no_ping                        ; no memory: idle closes without the round trip
    mov     rdi, rbx
    call    ha_conn_go_on                   ; eax = 1 when it closed the connection
    jmp     .out
.no_ping:
    or      dword [r12 + h2.flags], H2F_NOTICE_ACKED  ; nothing to wait for: close when idle
    mov     rdi, rbx
    call    ha_conn_go_on
    jmp     .out
.unsent:
    or      dword [r12 + h2.flags], H2F_NOTICE_ACKED  ; no notice went out: none to wait on
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; h2_slot: the slot of the active stream with an id, by four ids per compare from h2.ids (SSE2,
; the x86-64 baseline: no tier needed for at most HA_H2_SLOTS ids). Every frame that names
; a stream looks it up, so the cost is per frame: the scan it replaced followed each active
; stream's pointer to read its id, up to 100 dependent loads even for a stream long gone. A
; slot past stream_count holds a stale id (a removed stream's, or 0), so a match there means
; none; ids are never reused (they only increase), so no active stream shares a stale id.
;   (2027-01-01) More streams than that are in a table with an index of their ids (h2_room), and are looked up there.
;   In: r12 = h2, edi = id. Out: eax = the slot, or -1 (rax's upper half 0 either way with a
;   slot; -1 sign-extended otherwise). Clobbers rcx, rdx, xmm0, xmm1 and the flags.
; -----------------------------------------------------------------------------
align 16
h2_slot:
    xor     edx, edx
    cmp     [r12 + h2.index], rdx
    jne     .indexed
    mov     ecx, [r12 + h2.stream_count]
    movd    xmm0, edi
    pshufd  xmm0, xmm0, 0                   ; the id in all four lanes
.block:
    cmp     edx, ecx
    jae     .none
    movdqu  xmm1, [r12 + h2.ids + rdx * 4]  ; the padding keeps the last load inside h2
    pcmpeqd xmm1, xmm0
    pmovmskb eax, xmm1
    test    eax, eax
    jnz     .match
    add     edx, 4
    jmp     .block
.match:
    bsf     eax, eax                        ; the first matching lane: an active one comes
    shr     eax, 2                          ; before any stale one of this block
    add     eax, edx
    cmp     eax, ecx
    jae     .none                           ; a stale id past the active ones
    ret
.indexed:
    call    h2_probe
    test    ecx, ecx
    jz      .none
    shr     rcx, 32
    mov     eax, ecx
    ret
.none:
    mov     rax, -1
    ret

; -----------------------------------------------------------------------------
; H2_PLACE: the place in the index that is an id's own, still to be cut to the index's size. Twice a product with a random odd number (h2.index_times), the first one's upper half
; folded into its lower one between the two: no client knows the number, so none can choose ids that fall together.
;   Once would be enough for that, and not for the ids that every client has, one behind another: their places then lie evenly apart, and for a few numbers in a hundred so close that
;   they pile up. Of 4,000 numbers (2027-01-01, 512 ids in 1,024 places) the average search looked at 1.1 places for most, at 16 to 24 for one in a hundred and at 200 for one in a thousand:
;   and a server keeps its number for as long as it lives. With the second product it is 1.5 for every one of them, and 1.9 in the worst.
;   %1 = a 64-bit register with the id, its upper half 0: gets the place. %2 = one to spoil. r12 = h2. Changes the flags.
; -----------------------------------------------------------------------------
%macro H2_PLACE 2
    imul    %1, [r12 + h2.index_times]
    mov     %2, %1
    shr     %2, 32
    xor     %1, %2
    imul    %1, [r12 + h2.index_times]
    shr     %1, 32
%endmacro

; -----------------------------------------------------------------------------
; h2_probe: an id in the index of a large table of streams. The index is a hash table with open addressing: where an id's own place (H2_PLACE) is taken, it is in the next one that was
; free. It is half empty at the least, so a place or two are looked at.
;   In: r12 = h2 (h2.index set), edi = id. Out: rcx = the entry (the id, its slot << 32), or 0: none has the id (0 never has); eax = the entry's number, or that of the
;   free place that ended the search; rdx = the index. Clobbers the flags.
; -----------------------------------------------------------------------------
align 16
h2_probe:
    mov     rdx, [r12 + h2.index]
    mov     eax, edi
    H2_PLACE rax, rcx
.entry:
    and     eax, [r12 + h2.index_mask]
    mov     rcx, [rdx + rax * 8]
    cmp     ecx, edi
    je      .out
    test    ecx, ecx
    jz      .out
    inc     eax
    jmp     .entry
.out:
    ret

; -----------------------------------------------------------------------------
; h2_index: an id and its slot into the index of a large table. In: r12 = h2, edi = id, not in it, esi = slot. Clobbers rax, rcx, rdx, rsi and the flags.
; -----------------------------------------------------------------------------
align 16
h2_index:
    mov     rdx, [r12 + h2.index]
    mov     eax, edi
    H2_PLACE rax, rcx
.entry:
    and     eax, [r12 + h2.index_mask]
    cmp     dword [rdx + rax * 8], 0
    je      .free
    inc     eax
    jmp     .entry
.free:
    mov     [rdx + rax * 8], edi
    mov     [rdx + rax * 8 + 4], esi
    ret

; -----------------------------------------------------------------------------
; h2_room: room for one more active stream. Struc h2 itself has room for as many as a client may have by default, and for this side's pushes. Where the server's
; limits let a client have more (httpasm_h2_limits.max_streams) and it does, the streams' addresses move into a block of their own, twice as large each
; time, with an index of the ids behind them: to compare the ids would take every frame the longer the more streams there are.
;   The block goes with the connection's state: once it idles (h2_fold), or ends.
;   In: rbx = conn, r12 = h2. Out: eax = 0, or -ENOMEM (nothing changed). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_room:
    mov     eax, [r12 + h2.stream_count]
    cmp     eax, [r12 + h2.room]
    jae     .larger
    xor     eax, eax
    ret
.larger:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     r13d, [r12 + h2.room]
    add     r13d, r13d
    mov     eax, HA_H2_SLOTS_LARGE
    cmp     r13d, eax
    cmovb   r13d, eax
    mov     edi, r13d
    mov     esi, 24                         ; for each slot an address, and two entries of the index
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    mov     r15d, [r12 + h2.stream_count]
    mov     rdi, rax
    mov     rsi, [r12 + h2.streams_at]
    mov     ecx, r15d
    rep     movsq
    mov     rdi, [r12 + h2.table]           ; (0 the first time)
    call    free wrt ..plt
    mov     [r12 + h2.table], r14
    mov     [r12 + h2.streams_at], r14
    mov     [r12 + h2.room], r13d
    lea     rax, [r14 + r13 * 8]
    mov     [r12 + h2.index], rax
    lea     eax, [r13 + r13 - 1]
    mov     [r12 + h2.index_mask], eax
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     rax, [rax + server.h2_ids]
    mov     [r12 + h2.index_times], rax
    xor     r13d, r13d
.stream:
    mov     rax, [r14 + r13 * 8]            ; (there is one at the least: the room was full)
    mov     edi, [rax + h2stream.id]
    mov     esi, r13d
    call    h2_index
    inc     r13d
    cmp     r13d, r15d
    jb      .stream
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_enter: a stream is active from here on.
;   In: r12 = h2, rdi = the stream, its id set. There is room for it (h2_room). Clobbers rax, rcx, rdx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
h2_enter:
    mov     esi, [r12 + h2.stream_count]
    mov     rdx, [r12 + h2.streams_at]
    mov     [rdx + rsi * 8], rdi
    mov     edi, [rdi + h2stream.id]
    inc     dword [r12 + h2.stream_count]
    cmp     qword [r12 + h2.index], 0
    jne     h2_index                        ; (a tail call)
    mov     [r12 + h2.ids + rsi * 4], edi   ; h2_slot finds it by this
    ret

; -----------------------------------------------------------------------------
; h2_leave: a stream is active no more: the last one takes its slot.
;   In: r12 = h2, edi = its id. Out: eax = the slot, or -1: it was not active. Clobbers rcx, rdx, rsi, rdi, r8-r11, xmm0, xmm1 and the flags.
; -----------------------------------------------------------------------------
align 16
h2_leave:
    call    h2_slot
    test    eax, eax
    js      .out
    mov     ecx, [r12 + h2.stream_count]
    dec     ecx
    mov     [r12 + h2.stream_count], ecx
    mov     rdx, [r12 + h2.streams_at]
    mov     rsi, [rdx + rcx * 8]            ; (or it is the last one itself)
    mov     [rdx + rax * 8], rsi
    cmp     qword [r12 + h2.index], 0
    jne     .indexed
    mov     edx, [r12 + h2.ids + rcx * 4]
    mov     [r12 + h2.ids + rax * 4], edx
.out:
    ret
.indexed:
    mov     r8d, edi
    mov     r9d, eax
    mov     edi, [rsi + h2stream.id]
    call    h2_probe
    mov     [rdx + rax * 8 + 4], r9d        ; the last one's entry: its slot is this from now on
    mov     edi, r8d
    call    h2_probe                        ; and the entry that goes: number eax
    ; The entries behind it, up to the first free place, may be where they are because this one was in their way. Each that would not be found past a free place here comes
    ; into it, and leaves one of its own: so no search ever meets a gap before its id, and nothing has to mark where one was.
    mov     r10d, [r12 + h2.index_mask]
    mov     ecx, eax
.behind:
    inc     ecx
    and     ecx, r10d
    mov     rsi, [rdx + rcx * 8]
    test    esi, esi
    jz      .free
    mov     r8d, esi
    H2_PLACE r8, r11
    mov     edi, ecx
    sub     edi, r8d
    and     edi, r10d                       ; how far it is from there
    mov     r11d, ecx
    sub     r11d, eax
    and     r11d, r10d                      ; and from the free one
    cmp     edi, r11d
    jb      .behind                         ; its own lies behind the free one
    mov     [rdx + rax * 8], rsi
    mov     eax, ecx
    jmp     .behind
.free:
    mov     qword [rdx + rax * 8], 0
    mov     eax, r9d
    ret

; -----------------------------------------------------------------------------
; h2_find: the active stream with an id (h2_slot).
;   In: r12 = h2, edi = id. Out: rax = the stream, or 0. Clobbers rcx, rdx, xmm0, xmm1 and the
;   flags (callers rely on it calling nothing: it touches no other register).
; -----------------------------------------------------------------------------
align 16
h2_find:
    call    h2_slot
    test    eax, eax
    js      .none
    mov     rcx, [r12 + h2.streams_at]
    mov     rax, [rcx + rax * 8]
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; h2_remember: records how a stream closed, in the ring of recent ones.
;   In: r12 = h2, edi = id, esi = H2C_*. Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_remember:
    mov     eax, esi
    shl     rax, 32
    or      rax, rdi                        ; edi's upper half is 0
    mov     ecx, [r12 + h2.closed_next]
    mov     [r12 + h2.closed + rcx * 8], rax
    inc     ecx
    cmp     ecx, HA_H2_CLOSED_RING
    jb      .stored
    xor     ecx, ecx
.stored:
    mov     [r12 + h2.closed_next], ecx
    ret

; -----------------------------------------------------------------------------
; h2_closed_how: how a stream not active any more closed, if it is still remembered.
;   In: r12 = h2, edi = id. Out: eax = H2C_*, or 0 (never opened, or forgotten).
;   Clobbers rcx, rdx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_closed_how:
    xor     ecx, ecx
.next:
    mov     rdx, [r12 + h2.closed + rcx * 8]
    cmp     edx, edi
    je      .found
    inc     ecx
    cmp     ecx, HA_H2_CLOSED_RING
    jb      .next
    xor     eax, eax
    ret
.found:
    shr     rdx, 32
    mov     eax, edx
    test    edi, edi
    jnz     .out
    xor     eax, eax                        ; id 0 is never a stream (empty slots hold 0)
.out:
    ret

; -----------------------------------------------------------------------------
; h2_idle: whether a stream id names an idle stream (RFC 9113 5.1: never opened, so any frame on
; it but HEADERS or PRIORITY is a connection error PROTOCOL_ERROR): an odd id past the last one
; the client opened, or (M4 step 8) an even one at or past the next this side would promise - ids
; only rise (5.1.1), so every lower even id was promised once and is reserved, open or closed.
; Before step 8 every even id counted as "closed" below the client's last stream: no frame of the
; client's could name a stream this side opened, as none was.
;   In: r12 = h2, edi = id (not 0). Out: CF set when idle. Clobbers eax and the other flags.
; -----------------------------------------------------------------------------
align 16
h2_idle:
    test    edi, 1
    jz      .even
    cmp     [r12 + h2.last_stream], edi     ; below the id: idle (CF)
    ret
.even:
    mov     eax, [r12 + h2.next_push]       ; 2 or more: the last promised id is next_push - 2
    dec     eax
    cmp     eax, edi                        ; next_push - 1 below the id, i.e. the id at or past
    ret                                     ; next_push: idle (CF)

; -----------------------------------------------------------------------------
; h2_free_stream: frees a stream and everything it owns: a client's goes back to the worker (its connection's, which outlives its streams as a zombie too), one that this
; side promised, which any thread may have made (h2_push_stream), to the allocator. In: rdi = stream.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_free_stream:
    push    rbx
    mov     rbx, rdi
    mov     rax, [rbx + h2stream.body]
    or      rax, [rbx + h2stream.out]
    or      rax, [rbx + h2stream.head]
    or      rax, [rbx + h2stream.tail]
    or      rax, [rbx + h2stream.loan]
    or      rax, [rbx + h2stream.exchange + exchange.flow]
    jz      .block                          ; nothing beside its block, as with nearly every request
    call    h2_answer_drop                  ; (rdi) what was lent to its answer, or waits of one in parts
    mov     rdi, [rbx + h2stream.exchange + exchange.flow]
    call    ha_flow_over
    mov     rdi, [rbx + h2stream.body]
    call    free wrt ..plt
    mov     rdi, [rbx + h2stream.out]
    call    free wrt ..plt
    mov     rdi, [rbx + h2stream.head]
    call    free wrt ..plt
    mov     rdi, [rbx + h2stream.tail]
    call    free wrt ..plt
.block:
    mov     edx, [rbx + h2stream.flags]
    test    edx, HSF_PUSHED
    jnz     .promised
    shr     edx, HSF_LARGE_BIT
    and     edx, 1
    mov     rdi, [rbx + h2stream.conn]
    mov     rdi, [rdi + conn.worker]
    mov     rsi, rbx
    pop     rbx
    jmp     ha_h2_stream_give               ; (a tail call)
.promised:
    mov     rdi, rbx
    pop     rbx
    jmp     free wrt ..plt                  ; (a tail call)

; -----------------------------------------------------------------------------
; h2_answer_drop: nothing of a stream's answer that waits leaves any more: what was lent is over, and the trailers behind it go nowhere.
;   In: rdi = stream (in neither list, or its connection closes). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_answer_drop:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     rbx, rdi
    mov     r13, [rbx + h2stream.conn]
    mov     r13, [r13 + conn.worker]
    mov     r12, [rbx + h2stream.loan]
    mov     qword [rbx + h2stream.loan], 0
.loan:
    test    r12, r12
    jz      .tail
    mov     rdi, r12
    mov     r12, [r12 + loan.chain]         ; (read first: the loan goes into another list)
    mov     rsi, r13
    call    ha_loan_over
    jmp     .loan
.tail:
    mov     rcx, [rbx + h2stream.exchange + exchange.flow]
    test    rcx, rcx
    jz      .out
    xor     eax, eax
    mov     [rcx + xflow.first], rax
    mov     [rcx + xflow.last], rax
    mov     [rcx + xflow.tail], rax
    mov     rdi, [rcx + xflow.tail_block]
    mov     [rcx + xflow.tail_block], rax
    call    free wrt ..plt                  ; (free(NULL) does nothing)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; h2_detach: a stream that its program has still is none of the connection's any more: it was reset, or its connection closes, or its client has all of the answer, and the program goes on with what a HEAD's GET would
; bring. It is freed with the program's last word on it (ha_h2_part, ha_h2_completion), or as its handler returns.
;   Unless the answer had ended, the client has no more of it: whoever asked hears of that (ha_exchange_gone), and what waits is the program's again.
;   In: rdi = stream (HSF_DEFERRED or HSF_IN_HANDLER). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_detach:
    or      dword [rdi + h2stream.flags], HSF_CANCELLED
    test    dword [rdi + h2stream.flags], HSF_END_SENT
    jnz     .out
    push    rdi                             ; (aligned for the call)
    call    h2_answer_drop
    pop     rdi
    lea     rsi, [rdi + h2stream.exchange]
    mov     rdi, [rdi + h2stream.conn]
    mov     rdi, [rdi + conn.worker]
    jmp     ha_exchange_gone                ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; h2_waits: a stream's content waits, and its own window would let some of it go: the stream goes to the end of one of the connection's two lists of such (h2.held, h2.lent),
; unless it is there. So whatever lets content go - a WINDOW_UPDATE, the socket - finds those that it is for, however many streams the client has open. Until 2027-01-01 it looked at
; every one: with 99 others open, an update by one octet cost 11 times what a PING does for as many octets (tests/native/floods.c, dribble-behind).
;   (2027-01-01) Its own time stands still while it is there: its window is open, so its client owes it nothing. All who wait here wait for the connection's window together, whose clock starts
; with the first of them.
;   In: rbx = conn, rdi = stream, rax = the list. Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_waits:
    cmp     qword [rdi + h2stream.waits + h2links.next], 0
    jne     .there
    mov     rcx, [rax + h2links.previous]
    mov     [rdi + h2stream.waits + h2links.next], rax
    mov     [rdi + h2stream.waits + h2links.previous], rcx
    mov     [rcx + h2links.next], rdi
    mov     [rax + h2links.previous], rdi
    H2_CLOCK rax, rcx                       ; (rcx = h2 from here on)
    sub     [rdi + h2stream.moved_since], rax       ; (how long it ran until now, negative)
    inc     dword [rcx + h2.waiting]
    cmp     dword [rcx + h2.waiting], 1
    jne     .there
    sub     [rcx + h2.window_waited], rax
.there:
    ret

; -----------------------------------------------------------------------------
; h2_waits_no_more: a stream leaves the list that it is in, if it is in one: its content went, or its own window is shut, or it ends. Its own time goes on from where it stood, and with the
; last one the clock of the connection's window stops.
;   In: rbx = conn, rdi = stream. Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_waits_no_more:
    mov     rax, [rdi + h2stream.waits + h2links.next]
    test    rax, rax
    jz      .out
    mov     rcx, [rdi + h2stream.waits + h2links.previous]
    mov     [rcx + h2links.next], rax
    mov     [rax + h2links.previous], rcx
    mov     qword [rdi + h2stream.waits + h2links.next], 0
    H2_CLOCK rax, rcx
    add     [rdi + h2stream.moved_since], rax
    dec     dword [rcx + h2.waiting]
    jnz     .out
    add     [rcx + h2.window_waited], rax
.out:
    ret

; -----------------------------------------------------------------------------
; h2_due: a clock of a kind starts on the connection, a stream's or a field block's: it is looked at before the earliest moment at which that may end.
;   In: rbx = conn, esi = CK_*. Clobbers rax, rcx, rdx, rsi, rdi and the flags.
; h2_answer_waits: an answer's content does not go at once: from here on its client is waited for, and the clock of the stream runs, until it waits for the connection's window (h2_waits).
;   In: rbx = conn, rdi = stream (answered, in neither list), rax = the octets of its content that went already. Clobbers the same.
; -----------------------------------------------------------------------------
align 16
h2_answer_waits:
    mov     [rdi + h2stream.moved], rax     ; (what was there is how much of its request came)
    H2_CLOCK rax, rcx
    mov     [rdi + h2stream.moved_since], rax
    mov     esi, CK_ANSWER
h2_due:
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     esi, [rax + server.clock_ms + rsi * 4]
    mov     rdi, rbx
    jmp     ha_due_by                       ; (a tail call)

; -----------------------------------------------------------------------------
; h2_close: a stream leaves the active set, and is remembered with how it closed. A stream
; whose handler still holds its exchange (deferred, or running now) is detached instead of
; freed (HSF_CANCELLED): its owner frees it when the handler returns or the answer comes.
;   (2027-01-01) Behind the last one the next request is waited for, from here on. Before, each request that came began a new time for the whole connection, and with each its streams were judged
; once the last time was so long ago.
;   In: rbx = conn, r12 = h2, rdi = stream, esi = H2C_*. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_close:
    push    r13
    mov     r13, rdi
    call    h2_waits_no_more                ; (reset, or its last octets have just gone)
    mov     edi, [r13 + h2stream.id]
    call    h2_remember
    mov     edi, [r13 + h2stream.id]        ; out of the active set
    call    h2_leave
    test    eax, eax
    js      .removed                        ; not active (closed before)
    ; (M4 step 8) A promised stream gives its room back: one more push may be promised.
    test    dword [r13 + h2stream.flags], HSF_PUSHED
    jz      .own
    dec     dword [r12 + h2.pushes]
.own:
    cmp     dword [r12 + h2.stream_count], 0
    jne     .removed
    times -(CK_IDLE != 0) db 0
    xor     esi, esi
    mov     [r12 + h2.window_waited], rsi   ; no answer waits any more: what the next ones have to wait for is counted from nothing
    mov     [r12 + h2.window_taken], rsi
    mov     rdi, rbx
    call    ha_clock_start
.removed:
    test    dword [r13 + h2stream.flags], HSF_DEFERRED | HSF_IN_HANDLER
    jz      .free
    mov     rdi, r13
    call    h2_detach
    jmp     .out
.free:
    mov     rdi, r13
    call    h2_free_stream
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_h2_expire: what the judge of a connection's time (ha_conn_expire) asks of HTTP/2, where each request has a stream of its own and so a time of its own. Who is too slow with one loses that one:
;   a client that holds up a hundred streams behind a trickle of real requests is found out as soon as one that has a single one.
;   - Is the client there at all? Where the server asks for that (httpasm_h2_limits.ping_delay_ms) it sends a PING behind so long a silence, and with no sign of life behind it the
;     connection ends (INTERNAL_ERROR, as Kestrel's). Any frame is one.
;   - A field block that began has the time of a head, all of it together. Nothing else may come on the connection before it ends (RFC 9113 6.10), so it is the connection that ends then, too.
;   - A request's content has to keep a pace, as HTTP/1.1's has (ha_conn_expire). Too slow (RUDY), it is answered 408 (RFC 9110 15.5.9), and reset with NO_ERROR, since its request never ended.
;   - An answer whose stream's window is shut has to be taken at a pace: too slow (a client that never opens it holds the answer's memory), the stream is reset with CANCEL. It is judged by its own
;     octets, and by the time in which nothing else held it back.
;   - Answers that the connection's window holds back wait for it together, in turn, the last one for all that are before it. So whatever content the client lets through counts for all of
;     them, and where it is too little all of them are reset. Content alone: by everything that leaves, a window that stays shut would be paid for with small answers that need none
;     (LoanTests.EndsAStreamWhoseConnectionsWindowStaysShut); and by each stream's own octets a slow client that asks for a hundred things at once would lose the last ones.
;   - How fast the socket takes them is the connection's business (ha_conn_expire), and all of this time stands still while it is full.
;   - Streams that the program holds, or its handler, are theirs to finish. But what the program gave of an answer in parts is its client's to take, as a whole one is: while some of it waits the stream is judged, and lost
;     if that takes too long.
;   In: rdi = conn (it speaks HTTP/2, folded or not; its handshake is over, and nothing of its output waits; none whose last GOAWAY is written, for that one lingers).
;   Out: eax = the ms until it has to be looked at again; edx = 1 where no request is under way on it, so that the time until the next one counts, else 0. Where there was
;   something to say - a PING, an answer, a reset, a GOAWAY - that has been sent, and the connection may be closed by it: then these are 1 and 0.
;   Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_expire:function hidden (ha_h2_expire.end - ha_h2_expire)
align 16
ha_h2_expire:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; six pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + conn.h2]
    test    r12, r12
    jnz     .unfolded
    mov     r12, [rbx + conn.h2_folded]     ; (as H2_STATE_KEPT: this one speaks HTTP/2)
    sub     r12, h2.send_window - h2folded.kept
.unfolded:
    mov     rax, [rbx + conn.worker]
    mov     r13, [rax + worker.server]
    mov     r14, [rax + worker.clients_ms]
    mov     r15d, HTTPASM_NO_LIMIT          ; nobody has asked for another look yet

    mov     eax, [r13 + server.h2 + httpasm_h2_limits.ping_delay_ms]
    test    eax, eax
    jz      .there
    mov     rcx, [r12 + h2.ping_at]
    test    rcx, rcx
    jnz     .asked
    add     rax, [r12 + h2.heard]
    add     rax, HA_TICK_MS                 ; (as every clock has one more: server.clock_ms)
    sub     rax, r14
    jg      .not_silent_yet
    mov     [r12 + h2.ping_at], r14
    mov     edi, H2_PING
    xor     esi, esi
    xor     edx, edx
    lea     rcx, [rel s_alive_ping]
    mov     r8d, 8
    call    h2_control_frame
    test    eax, eax
    jz      .there
    jmp     .judged                         ; (no memory for it: the connection ends)
.asked:
    mov     eax, [r13 + server.h2 + httpasm_h2_limits.ping_timeout_ms]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .there
    lea     rax, [rax + rcx + HA_TICK_MS]
    sub     rax, r14
    jle     .given_up
.not_silent_yet:
    call    .within
.there:
    cmp     qword [rbx + conn.h2], 0
    je      .idle                           ; folded: no stream is open, and no field block
    sub     r14, [r12 + h2.stood]           ; from here on in the connection's own time (H2_CLOCK), which goes, for nothing of the output waits

    cmp     dword [r12 + h2.block_stream], 0
    je      .streams
    mov     eax, [r13 + server.clock_ms + CK_HEAD * 4]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .streams
    add     rax, [r12 + h2.block_since]
    sub     rax, r14
    jle     .given_up
    call    .within
.streams:
    cmp     dword [r12 + h2.waiting], 0
    je      .each
    ; Somebody waits for the connection's window, for the output is empty, and all who do for one and the same.
    mov     ecx, [r13 + server.answer_rate]
    cmp     ecx, HTTPASM_NO_LIMIT
    je      .each
    mov     r9, r14
    add     r9, [r12 + h2.window_waited]    ; how long they have waited
    mov     eax, [r13 + server.clock_ms + CK_ANSWER * 4]
    test    ecx, ecx
    jz      .window_by_windows
    xor     r10d, r10d
    lea     rdx, [r12 + h2.held]
    call    .left_in
    lea     rdx, [r12 + h2.lent]
    call    .left_in
    mov     rax, r10
    mov     rsi, [r12 + h2.window_taken]
    mov     rdi, r13
    call    ha_answer_ms
    sub     rax, r9
    jg      .window_later
.window_shut:
    ; Each of them leaves its list with this, and the one behind it is the first.
    mov     rdi, [r12 + h2.held + h2links.next]
    lea     rax, [r12 + h2.held]
    cmp     rdi, rax
    jne     .window_lost
    mov     rdi, [r12 + h2.lent + h2links.next]
    lea     rax, [r12 + h2.lent]
    cmp     rdi, rax
    je      .each
.window_lost:
    mov     edi, [rdi + h2stream.id]
    mov     esi, H2_CANCEL
    call    h2_stream_error
    test    dword [r12 + h2.flags], H2F_CLOSING
    jz      .window_shut
    jmp     .judged                         ; (no memory for the reset: the connection ends)
.window_by_windows:
    ; No rate is set: .min_rate in each window of eax ms.
    sub     rax, r9
    jg      .window_later
    mov     eax, [r13 + server.min_rate]
    imul    rax, r9                         ; what the window needed, in thousandths of octets
    imul    rcx, [r12 + h2.window_taken], 1000
    cmp     rcx, rax
    jb      .window_shut
    mov     qword [r12 + h2.window_taken], 0
    mov     rax, r14
    neg     rax
    mov     [r12 + h2.window_waited], rax
    jmp     .streams                        ; a new one: once more, for its end
.window_later:
    call    .within
.each:
    xor     ebp, ebp                        ; the slot
.stream:
    cmp     ebp, [r12 + h2.stream_count]
    jae     .judged
    mov     rax, [r12 + h2.streams_at]
    mov     r8, [rax + rbp * 8]
    mov     edx, [r8 + h2stream.flags]
    test    edx, HSF_DEFERRED | HSF_IN_HANDLER
    jz      .clients
    test    edx, HSF_PARTS
    jz      .next
    cmp     qword [r8 + h2stream.loan], 0
    je      .next                           ; the client has what there is: the program makes the next part
.clients:
    mov     eax, [r8 + h2stream.id]
    cmp     eax, [r12 + h2.block_stream]
    jne     .begun
    cmp     dword [r12 + h2.block_kind], H2K_REQUEST
    je      .next                           ; its head is under way: judged above, and it has no content yet
.begun:
    mov     r9, r14
    sub     r9, [r8 + h2stream.moved_since] ; how long its clock has run
    mov     rdi, r13
    test    edx, HSF_ANSWERED
    jnz     .answer
    mov     eax, [r13 + server.clock_ms + CK_BODY * 4]
    mov     ecx, [r13 + server.body_rate]
    test    ecx, ecx
    jz      .window
    cmp     ecx, HTTPASM_NO_LIMIT
    je      .next
    mov     rax, [r8 + h2stream.moved]
    call    ha_content_ms
    jmp     .allowed
.answer:
    mov     ecx, [r13 + server.answer_rate]
    cmp     ecx, HTTPASM_NO_LIMIT
    je      .next
    mov     eax, [r13 + server.clock_ms + CK_ANSWER * 4]
    cmp     qword [r8 + h2stream.waits + h2links.next], 0
    jne     .later                          ; its time stands still. Nobody says when it goes on, so it is looked at again as if it did now
    test    ecx, ecx
    jz      .window
    call    .within                         ; (nor does anybody say when it comes to wait for the connection's window, whose clock starts then: one look in each grace sees both in time)
    call    .left
    mov     rsi, [r8 + h2stream.moved]
    call    ha_answer_ms
.allowed:
    sub     rax, r9
    jle     .stuck
.later:
    call    .within
.next:
    inc     ebp
    jmp     .stream
.window:
    ; No rate is set: .min_rate in each window of rax ms.
    sub     rax, r9
    jg      .later
    mov     eax, [r13 + server.min_rate]
    imul    rax, r9                         ; what the window needed, in thousandths of octets
    imul    rcx, [r8 + h2stream.moved], 1000
    cmp     rcx, rax
    jb      .stuck
    mov     qword [r8 + h2stream.moved], 0
    mov     [r8 + h2stream.moved_since], r14
    jmp     .stream                         ; a new one: once more, for its end
.stuck:
    test    dword [r8 + h2stream.flags], HSF_ANSWERED
    jnz     .cancel
    mov     rdi, r8
    mov     esi, 408
    call    h2_error_response
    jmp     .cut
.cancel:
    mov     edi, [r8 + h2stream.id]
    mov     esi, H2_CANCEL
    call    h2_stream_error
.cut:
    ; It left, and the last one has its slot now; or its 408 waits for a window, with a clock of its own since just now. Either way this slot is looked at once more.
    test    dword [r12 + h2.flags], H2F_CLOSING
    jz      .stream
    jmp     .judged                         ; (no memory for the reset: the connection ends)
.given_up:
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error
.judged:
    mov     ecx, [r12 + h2.stream_count]
    or      ecx, [r12 + h2.block_stream]
    xor     edx, edx
    cmp     ecx, 1
    adc     edx, 0                          ; 1 where there is neither
    jmp     .said
.idle:
    mov     edx, 1
.said:
    ; The output was empty: what is in it now was written here. (Without memory for a GOAWAY there is nothing, and the connection ends all the same.)
    mov     eax, [rbx + conn.flags]
    and     eax, C_CLOSE_AFTER
    or      rax, [rbx + conn.wlen]
    jnz     .send
    mov     eax, r15d
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.send:
    mov     rdi, rbx
    call    ha_conn_go_on
    mov     eax, 1                          ; what this look has changed the next one sees, which comes at once
    xor     edx, edx
    jmp     .out

; .within: the connection has to be looked at again in rax ms (more than 0) at the latest. A local call. Clobbers the flags.
.within:
    cmp     rax, r15
    cmovb   r15, rax
    ret

; .left: what is left to send of an answer's content, of its copy or of what was lent, or all that waits of one in parts. A local call. In: r8 = stream. Out: rax = the octets. Clobbers rsi and the flags.
; .left_in: the same of all who are in one of the connection's two lists, added to r10. In: rdx = the list. Clobbers rax, rsi, r8 and the flags.
.left:
    mov     rax, [r8 + h2stream.out_length]
    sub     rax, [r8 + h2stream.out_sent]
    mov     rsi, [r8 + h2stream.loan]
    test    rsi, rsi
    jz      .copied
    mov     rax, [rsi + loan.left]
    test    dword [r8 + h2stream.flags], HSF_PARTS
    jz      .copied
    mov     rsi, [r8 + h2stream.exchange + exchange.flow]
    mov     rax, [rsi + xflow.posted]       ; (the program may add to it at this moment)
    sub     rax, [rsi + xflow.left]
.copied:
    ret
.left_in:
    mov     r8, rdx
.left_next:
    mov     r8, [r8 + h2links.next]         ; (a stream's links are at its front)
    cmp     r8, rdx
    je      .copied
    call    .left
    add     r10, rax
    jmp     .left_next
.end:

; -----------------------------------------------------------------------------
; h2_glitch: spends one glitch of the connection's budget (RFC9113-10.5-6: "track the use of
; these features and set limits on their use"). A glitch is a frame that costs this side work
; and moves no request forward: PRIORITY, an empty DATA frame without END_STREAM, a frame of an
; unknown type, or any frame that makes this side reset a stream (h2_peer_stream_error). Each
; is legal and cheap alone; floods of them are CVE-2019-9513 (PRIORITY), CVE-2019-9518 (empty
; frames), CVE-2019-9514 and CVE-2025-8671 (resets the peer provokes). The budget is a token
; bucket in thousandths of a glitch: it refills by HA_H2_GLITCH_RATE a second, by the worker's
; clock (refreshed after every wait), and holds at most HA_H2_GLITCH_BURST. Spent, the
; connection ends with ENHANCE_YOUR_CALM (RFC9113-10.5-6#2).
;   In: rbx = conn, r12 = h2. Out: eax = 1 when the connection is closing now (the caller acts
;   on the frame no further), else 0. Clobbers every caller-saved register.
; h2_glitches: esi of them at once, for a frame that costs more than one.
; -----------------------------------------------------------------------------
align 16
h2_glitch:
    mov     esi, 1
h2_glitches:
    imul    rsi, rsi, 1000                  ; (esi was written as 32 bits: its upper half is 0)
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     rcx, rax
    sub     rcx, [r12 + h2.glitch_time]     ; the ms since the last refill (never negative:
    mov     [r12 + h2.glitch_time], rax     ; the clock is monotonic)
    imul    rcx, rcx, HA_H2_GLITCH_RATE     ; thousandths earned: rate per second = per 1000 ms
    add     rcx, [r12 + h2.glitch_tokens]
    mov     edx, HA_H2_GLITCH_BURST * 1000
    cmp     rcx, rdx
    cmova   rcx, rdx                        ; a full bucket holds the burst, no more
    sub     rcx, rsi                        ; this glitch, or these
    jb      .spent
    mov     [r12 + h2.glitch_tokens], rcx
    xor     eax, eax
    ret
.spent:
    mov     qword [r12 + h2.glitch_tokens], 0
    sub     rsp, 8
    mov     edi, H2_ENHANCE_YOUR_CALM
    call    h2_connection_error
    add     rsp, 8
    mov     eax, 1
    ret

; -----------------------------------------------------------------------------
; h2_count_reset: one more active stream ended by a reset - the peer's RST_STREAM, or one this
; side sent because of the peer's frames (h2_peer_stream_error). Either frees a stream slot
; while the request's handler may still be at work: CVE-2023-44487 (rapid reset) does it with
; the client's own RST_STREAM, CVE-2025-8671 ("MadeYouReset") by provoking the server's. Past
; HA_H2_RESET_FLOOR resets, more than one reset for every two streams opened is
; ENHANCE_YOUR_CALM (RFC9113-10.5-6#2).
;   In: rbx = conn, r12 = h2. Out: eax = 1 when the connection is closing now, else 0.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_count_reset:
    inc     dword [r12 + h2.resets]
    mov     eax, [r12 + h2.resets]
    cmp     eax, HA_H2_RESET_FLOOR
    jbe     .fine
    shl     rax, 1
    cmp     rax, [r12 + h2.opened]
    jbe     .fine
    sub     rsp, 8
    mov     edi, H2_ENHANCE_YOUR_CALM
    call    h2_connection_error
    add     rsp, 8
    mov     eax, 1
    ret
.fine:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; h2_peer_stream_error: a stream error the peer's frames caused (a malformed request, a frame
; on a closed stream, a WINDOW_UPDATE of 0, a window past 2^31 - 1, ...): RST_STREAM with the
; error, as h2_stream_error. It is also a glitch (h2_glitch), and when the stream was active,
; one more reset for the rapid-reset rule (h2_count_reset): a client that makes this side reset
; its streams frees their slots as surely as one that resets them itself (CVE-2025-8671). When
; either ends the connection, the RST_STREAM is not sent: the GOAWAY says it all. Stream errors
; of this side's own making (no memory, an early answer's NO_ERROR) use h2_stream_error.
;   In: rbx = conn, r12 = h2, edi = id, esi = the error code. Clobbers every caller-saved
;   register.
; -----------------------------------------------------------------------------
align 16
h2_peer_stream_error:
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13d, edi
    mov     r14d, esi
    call    h2_glitch
    test    eax, eax
    jnz     .out
    mov     edi, r13d
    call    h2_find
    test    rax, rax
    jz      .reset                          ; not active: no slot freed, nothing to count
    call    h2_count_reset
    test    eax, eax
    jnz     .out
.reset:
    mov     edi, r13d
    mov     esi, r14d
    call    h2_stream_error
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_stream_error: RST_STREAM with the error (RFC 9113 5.4.2); the stream, if active, closes as
; reset by this side (later frames already in flight are ignored), else is remembered so.
;   In: rbx = conn, r12 = h2, edi = id, esi = the error code. Clobbers caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h2_stream_error:
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13d, edi
    mov     edx, edi
    mov     edi, H2_RST_STREAM
    call    h2_u32_frame
    mov     edi, r13d
    call    h2_find
    test    rax, rax
    jz      .remember
    mov     rdi, rax
    mov     esi, H2C_RESET
    call    h2_close
    jmp     .out
.remember:
    ; Not active: a frame on a stream that closed before (a peer's reset, say) or never opened.
    ; A stream the ring holds already has its entry turned into this side's reset, so the
    ; peer's frames still in flight are ignored from now on instead of drawing one more
    ; RST_STREAM each (RFC9113-5.4.2-4#1: normally one per stream). Appending instead would
    ; leave the older entry first in h2_closed_how's search. The scan costs only on this error
    ; path; a normal close (h2_close) appends without one.
    test    r13d, r13d
    jz      .append                         ; id 0 is no stream (empty slots hold 0)
    xor     ecx, ecx
.scan:
    mov     rax, [r12 + h2.closed + rcx * 8]
    cmp     eax, r13d
    je      .update
    inc     ecx
    cmp     ecx, HA_H2_CLOSED_RING
    jb      .scan
.append:
    mov     edi, r13d
    mov     esi, H2C_RESET
    call    h2_remember
    jmp     .out
.update:
    mov     eax, H2C_RESET
    shl     rax, 32
    or      rax, r13                        ; r13's upper half is 0 (mov r13d above)
    mov     [r12 + h2.closed + rcx * 8], rax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_window_update: gives received octets back to the peer (RFC 9113 6.9).
;   In: rbx = conn, edi = stream id (0: the connection), esi = the increment.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_window_update:
    mov     edx, edi
    mov     edi, H2_WINDOW_UPDATE
    jmp     h2_u32_frame

; -----------------------------------------------------------------------------
; ha_h2_start: a connection speaks HTTP/2 from now on. Its state (with both HPACK tables) is
; one of the worker's blocks (ha_h2_state_take), the worker's decoding scratch is allocated on its first HTTP/2 connection, and this side's
; preface is written: SETTINGS, from the server's limits (MAX_CONCURRENT_STREAMS, INITIAL_WINDOW_SIZE,
; MAX_HEADER_LIST_SIZE, and the table and frame sizes where they are not the protocol's own;
; ENABLE_PUSH is a client's setting), and a WINDOW_UPDATE raising the connection's
; receive window to the server's.
;   MAX_HEADER_LIST_SIZE is max_head, or max_section where that is set. The RFC has a client count 32 octets more for each field than we do: one that
;   stays within it is sure to be let in.
;   In: rdi = conn. Out: eax = 0, or -ENOMEM. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_start:function hidden (ha_h2_start.end - ha_h2_start)
align 16
ha_h2_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 32                         ; five pushes + 32: aligned; the SETTINGS payload
    mov     rbx, rdi
    mov     r13, [rbx + conn.worker]
    mov     r14, [r13 + worker.server]
    ; The limits: max_head (the decoded field section) and max_fields, defaults for 0.
    mov     r15d, [r14 + server.limits + httpasm_h1_limits.max_head]
    mov     eax, HA_H1_DEFAULT_MAX_HEAD
    test    r15d, r15d
    cmovz   r15d, eax
    ; The worker's decoding scratch, made at its first HTTP/2 connection: both buffers or
    ; neither. The space is allocated last, so it alone says the scratch is whole, and when its
    ; allocation fails the fields array goes too. Until 2026-11-26 the fields alone were
    ; checked: after the space's allocation failed, the next HTTP/2 connection found the fields,
    ; took the scratch as ready, and decoded its first field block into a NULL space - a crash
    ; in hp_string (tests/native/faults, the 26th allocation failing).
    cmp     qword [r13 + worker.h2_space], 0
    jne     .scratch_ready
    mov     eax, [r14 + server.limits + httpasm_h1_limits.max_fields]
    mov     ecx, HA_H1_DEFAULT_MAX_FIELDS
    test    eax, eax
    cmovz   eax, ecx
    shl     eax, 5
    mov     edi, eax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r13 + worker.h2_fields], rax
    mov     edi, r15d
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_scratch_space
    mov     [r13 + worker.h2_space], rax
.scratch_ready:
    ; One block: the state, then the decoder's and the encoder's HPACK tables.
    mov     rdi, r13
    call    ha_h2_state_take
    test    rax, rax
    jz      .no_memory
    mov     rdi, rax
    mov     rsi, rbx
    call    ha_h2_state_made
    mov     r12, rax
    mov     [rbx + conn.h2], r12
    ; The decoder: size updates up to the server's limit. One below HTTP/2's own begins with that all the same, for the client fills its table so until it has seen
    ; our SETTINGS: their ACK lowers it (h2_settings).
    mov     rdi, [r12 + h2.decoder]
    mov     esi, [r14 + server.h2_decoder_octets]
    mov     edx, [r14 + server.h2 + httpasm_h2_limits.table]
    mov     eax, HA_H2_TABLE
    cmp     edx, eax
    cmovb   edx, eax
    xor     ecx, ecx
    call    httpasm_hpack_init
    ; The encoder: HTTP/2's own table, of which it uses what the server's limits leave it. Where that is less, or nothing, the first block says so in an octet or two: a client whose
    ; own limit shrinks may insist on the word (as nghttp2 does), and it is for the client to know that it was said already.
    mov     rdi, [r12 + h2.encoder]
    mov     esi, HA_H2_TABLE_OCTETS
    mov     edx, HA_H2_TABLE
    xor     ecx, ecx                        ; raw strings: cheaper to make and to read than Huffman, and loopback bandwidth is not scarce
    call    httpasm_hpack_init
    mov     rdi, [r12 + h2.encoder]
    mov     esi, [r14 + server.h2_own_table]
    call    httpasm_hpack_encoder_limit
    mov     qword [r12 + h2.send_window], H2_DEFAULT_WINDOW
    mov     eax, [r14 + server.h2 + httpasm_h2_limits.connection_window]
    mov     [r12 + h2.recv_window], rax
    mov     dword [r12 + h2.peer_window], H2_DEFAULT_WINDOW
    mov     dword [r12 + h2.peer_frame], H2_MIN_FRAME_SIZE
    ; (M4 step 8) Push, as RFC 9113 6.5.2 has a client's settings before its SETTINGS say:
    ; ENABLE_PUSH 1, no limit on concurrent streams; the first promised id is 2.
    mov     dword [r12 + h2.push_enabled], 1
    mov     dword [r12 + h2.peer_streams], 0xFFFFFFFF
    mov     dword [r12 + h2.next_push], 2
    mov     dword [r12 + h2.state], H2S_PREFACE
    mov     qword [r12 + h2.glitch_tokens], HA_H2_GLITCH_BURST * 1000  ; the whole burst
    mov     rcx, [rbx + conn.worker]
    mov     rax, [rcx + worker.now_ms]
    mov     [r12 + h2.glitch_time], rax
    ; The first request is waited for from here on; and its client is asked for a sign of life where it says nothing for so long. (Its silence begins with what stands in the input now, the preface
    ; at the least: h2.heard is written as that is read, before anybody asks for it.)
    mov     rdi, rbx
    mov     esi, CK_IDLE
    call    ha_clock_start
    mov     esi, [r14 + server.h2 + httpasm_h2_limits.ping_delay_ms]
    test    esi, esi
    jz      .no_pings
    call    ha_due_by
.no_pings:

    ; SETTINGS: 6-octet entries, big-endian: five at the most.
    mov     r8, rsp                         ; where the next one goes
    mov     eax, [r14 + server.h2 + httpasm_h2_limits.table]
    cmp     eax, HA_H2_TABLE
    je      .table_known
    mov     word [r8], 0x0100               ; HEADER_TABLE_SIZE (1)
    bswap   eax
    mov     [r8 + 2], eax
    add     r8, 6
.table_known:
    mov     word [r8], 0x0300               ; MAX_CONCURRENT_STREAMS (3)
    mov     eax, [r14 + server.h2 + httpasm_h2_limits.max_streams]
    bswap   eax
    mov     [r8 + 2], eax
    mov     word [r8 + 6], 0x0400           ; INITIAL_WINDOW_SIZE (4)
    mov     eax, [r14 + server.h2 + httpasm_h2_limits.stream_window]
    bswap   eax
    mov     [r8 + 8], eax
    add     r8, 12
    mov     eax, [r14 + server.h2 + httpasm_h2_limits.max_frame]
    cmp     eax, HA_H2_FRAME
    je      .frame_known
    mov     word [r8], 0x0500               ; MAX_FRAME_SIZE (5)
    bswap   eax
    mov     [r8 + 2], eax
    add     r8, 6
.frame_known:
    mov     word [r8], 0x0600               ; MAX_HEADER_LIST_SIZE (6)
    mov     eax, [r14 + server.limits + httpasm_h1_limits.max_section]
    test    eax, eax
    cmovz   eax, r15d
    bswap   eax
    mov     [r8 + 2], eax
    add     r8, 6
    mov     edi, H2_SETTINGS
    xor     esi, esi
    xor     edx, edx
    mov     rcx, rsp
    sub     r8, rcx
    call    h2_frame
    test    eax, eax
    jnz     .no_memory
    xor     edi, edi
    mov     esi, [r14 + server.h2 + httpasm_h2_limits.connection_window]
    sub     esi, H2_DEFAULT_WINDOW
    jz      .out                            ; the protocol's own (and eax = 0)
    call    h2_window_update
    test    eax, eax
    jz      .out
    jmp     .no_memory
.no_scratch_space:
    ; The fields array without its space is no scratch: freed, so the next connection makes
    ; both again (r13 = the worker; the frame keeps rsp aligned for the call).
    mov     rdi, [r13 + worker.h2_fields]
    call    free wrt ..plt
    mov     qword [r13 + worker.h2_fields], 0
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_free: the connection is closing. Every stream is freed but those a handler still
; holds (deferred): they are detached, each freed when its answer arrives. Then the state,
; folded or not (ha_h2_state_free).
;   In: rdi = conn. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_free:function hidden (ha_h2_free.end - ha_h2_free)
align 16
ha_h2_free:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, [rbx + conn.h2]
    test    r12, r12
    jz      .streams_done
.stream:
    mov     ecx, [r12 + h2.stream_count]
    test    ecx, ecx
    jz      .streams_done
    dec     ecx
    mov     [r12 + h2.stream_count], ecx
    mov     r13, [r12 + h2.streams_at]
    mov     r13, [r13 + rcx * 8]
    test    dword [r13 + h2stream.flags], HSF_DEFERRED
    jz      .free_stream
    mov     rdi, r13
    call    h2_detach
    jmp     .stream
.free_stream:
    mov     rdi, r13
    call    h2_free_stream
    jmp     .stream
.streams_done:
    mov     rdi, rbx
    call    ha_h2_state_free
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_left: the client has ended its side of the connection, all that it sent is taken in, and the program still works on streams of its: whoever asked hears of that (ha_exchange_left).
;   In: rdi = conn (conn.h2; conn.deferred above 0). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_left:function hidden (ha_h2_left.end - ha_h2_left)
align 16
ha_h2_left:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the call
    mov     r13, [rdi + conn.worker]
    mov     r12, [rdi + conn.h2]
    mov     ebx, [r12 + h2.stream_count]
.stream:
    dec     ebx
    js      .out
    mov     rsi, [r12 + h2.streams_at]
    mov     rsi, [rsi + rbx * 8]
    test    dword [rsi + h2stream.flags], HSF_DEFERRED
    jz      .stream                         ; its answer is given, and on its way
    lea     rsi, [rsi + h2stream.exchange]
    mov     rdi, r13
    call    ha_exchange_left
    jmp     .stream
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_process: the frames the input holds (see this file's header).
;   In: rdi = conn (HTTP/2). Out: eax = 1 when back-pressure stopped it (frames may wait in the
;   input: process again once the output drained), 0 otherwise. The consumed octets leave the
;   input; a partial frame stays, and the input grows to hold it. A connection that idled gets its state back first
;   (ha_h2_unfold); without memory for that it ends, its frames unread (GOAWAY with INTERNAL_ERROR). Clobbers every caller-saved
;   register.
; -----------------------------------------------------------------------------
global ha_h2_process:function hidden (ha_h2_process.end - ha_h2_process)
align 16
ha_h2_process:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     rbx, rdi
    xor     r13d, r13d                      ; the offset of the next frame
    xor     r15d, r15d                      ; the result: 1 for back-pressure
    mov     r12, [rbx + conn.h2]
    test    r12, r12
    jz      .idled
.frame:
    test    dword [r12 + h2.flags], H2F_CLOSING
    jnz     .consumed
    mov     rax, [rbx + conn.wlen]
    sub     rax, [rbx + conn.wsent]
    cmp     rax, HA_OUTPUT_HIGH
    ja      .pressure
    mov     rax, [rbx + conn.rlen]
    sub     rax, r13                        ; octets not consumed yet
    cmp     dword [r12 + h2.state], H2S_PREFACE
    jne     .header
    cmp     rax, H2_PREFACE_LENGTH          ; ha_h2_detect checked the 24 octets
    jb      .consumed
    add     r13, H2_PREFACE_LENGTH
    mov     dword [r12 + h2.state], H2S_SETTINGS
    jmp     .frame
.header:
    cmp     rax, H2_FRAME_HEADER
    jb      .consumed
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, r13                        ; the frame
    movzx   ecx, byte [rsi]                 ; length: 24 bits, big-endian
    shl     ecx, 16
    movzx   edx, byte [rsi + 1]
    shl     edx, 8
    or      ecx, edx
    movzx   edx, byte [rsi + 2]
    or      ecx, edx
    mov     rdx, [rbx + conn.worker]
    mov     rdx, [rdx + worker.server]
    cmp     ecx, [rdx + server.h2 + httpasm_h2_limits.max_frame]
    ja      .too_large
    lea     r14, [rcx + H2_FRAME_HEADER]    ; the whole frame's octets
    cmp     rax, r14
    jb      .partial
    mov     [r12 + h2.frame_length], ecx
    movzx   eax, byte [rsi + 3]
    mov     [r12 + h2.frame_type], eax
    movzx   eax, byte [rsi + 4]
    mov     [r12 + h2.frame_flags], eax
    mov     eax, [rsi + 5]
    bswap   eax
    and     eax, 0x7FFFFFFF                 ; the reserved bit means nothing (RFC 9113 4.1)
    mov     [r12 + h2.frame_stream], eax
    add     rsi, H2_FRAME_HEADER
    mov     [r12 + h2.frame_payload], rsi

    ; While a field block is open, only its CONTINUATIONs may come (RFC 9113 6.2, 6.10).
    mov     edx, [r12 + h2.frame_type]
    cmp     dword [r12 + h2.block_stream], 0
    je      .no_block
    cmp     edx, H2_CONTINUATION
    jne     .protocol_error
    cmp     eax, [r12 + h2.block_stream]
    jne     .protocol_error
.no_block:
    cmp     dword [r12 + h2.state], H2S_SETTINGS
    jne     .dispatch
    cmp     edx, H2_SETTINGS                ; the preface's SETTINGS comes first (RFC 9113 3.4)
    jne     .protocol_error
.dispatch:
    cmp     edx, H2_DATA
    je      .data
    cmp     edx, H2_HEADERS
    je      .headers
    cmp     edx, H2_PRIORITY
    je      .priority
    cmp     edx, H2_RST_STREAM
    je      .rst_stream
    cmp     edx, H2_SETTINGS
    je      .settings
    cmp     edx, H2_PUSH_PROMISE
    je      .protocol_error                 ; a client never pushes (RFC 9113 8.4)
    cmp     edx, H2_PING
    je      .ping
    cmp     edx, H2_GOAWAY
    je      .goaway
    cmp     edx, H2_WINDOW_UPDATE
    je      .window_update
    cmp     edx, H2_CONTINUATION
    je      .continuation
    ; An extension frame (a type this side does not know: RFC 9218's PRIORITY_UPDATE, say) is
    ; ignored (RFC 9113 5.5), and is a glitch (h2_glitch): a flood of them is pure overhead.
    call    h2_glitch
    jmp     .next
.data:
    call    h2_data
    jmp     .next
.headers:
    call    h2_headers
    jmp     .next
.priority:
    call    h2_priority
    jmp     .next
.rst_stream:
    call    h2_rst_stream
    jmp     .next
.settings:
    call    h2_settings
    jmp     .next
.ping:
    call    h2_ping
    jmp     .next
.goaway:
    call    h2_goaway
    jmp     .next
.window_update:
    call    h2_window_update_frame
    jmp     .next
.continuation:
    call    h2_continuation
.next:
    add     r13, r14
    jmp     .frame

.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .consumed
.too_large:
    mov     edi, H2_FRAME_SIZE_ERROR        ; past SETTINGS_MAX_FRAME_SIZE (RFC 9113 4.2)
    call    h2_connection_error
    jmp     .consumed
.pressure:
    mov     r15d, 1
    jmp     .consumed
.idled:
    cmp     qword [rbx + conn.rlen], 0
    je      .out                            ; nothing came: its output went, say (a stop's notice, on io_uring): it stays folded
    call    ha_h2_unfold                    ; (rdi = conn still)
    test    eax, eax
    mov     r12, [rbx + conn.h2]
    jz      .frame
    H2_STATE_KEPT r12, rbx                  ; no memory for it: folded still, it ends with a GOAWAY, whose last stream tells the
    mov     edi, H2_INTERNAL_ERROR          ; client that what it asks now was not looked at
    call    h2_connection_error
    mov     r13, [rbx + conn.rlen]
    call    .compact                        ; an input that nobody reads would keep its buffer
    jmp     .out
.partial:
    ; A frame not whole yet: the input must hold it from its start once the consumed octets
    ; leave (at most the frame size this side allows and 9 octets: 16393 by default).
    call    .compact
    mov     rdi, rbx
    mov     rsi, r14
    call    ha_input_reserve
    test    eax, eax
    jz      .finish
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error
    jmp     .finish
.consumed:
    call    .compact
.finish:
    ; Frames arriving are not activity by themselves: PING, SETTINGS, WINDOW_UPDATE and PRIORITY
    ; would keep an idle connection forever (but for PINGs, where the server wants it so: h2_ping). They are a sign of life and no more (h2.heard).
    ; The peer said GOAWAY: once no stream is active, the connection closes, with a GOAWAY of
    ; this side's first (RFC9113-6.8-7: a receiver done with the connection still says GOAWAY).
    ; It goes into the output here, before the flush half-closes the socket after it: written
    ; later, at the close itself, it could no longer be sent. NO_ERROR, so nothing is wrong;
    ; the function's other effects (input ignored, C_CLOSE_AFTER) are what a goodbye needs too.
    ; (A stream whose lent content goes on longer than that ends in a flush: h2_loan_ends has the same.)
    test    dword [r12 + h2.flags], H2F_GOAWAY_RECEIVED
    jz      .out
    cmp     dword [r12 + h2.stream_count], 0
    jne     .out
    mov     edi, H2_NO_ERROR
    call    h2_connection_error             ; once: it does nothing when closing already
.out:
    mov     eax, r15d
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .compact: the consumed octets leave the input (a local routine: called with rsp 8 below the
; aligned frame, it calls only ha_tls_consumed and ha_h2_heard, which need no alignment), the HTTPS 0-RTT
; mark moved down with them.
.compact:
    test    r13, r13
    jz      .compacted
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.clients_ms]
    mov     [r12 + h2.heard], rax           ; whole frames came, or the preface: its client is there
    cmp     qword [r12 + h2.ping_at], 0
    je      .not_asked
    mov     rdi, rbx
    mov     rdx, r12
    call    ha_h2_heard
.not_asked:
    mov     rdi, rbx
    mov     rsi, r13
    call    ha_tls_consumed                 ; (clobbers rax, rcx)
    mov     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + r13]
    mov     rcx, [rbx + conn.rlen]
    sub     rcx, r13
    mov     [rbx + conn.rlen], rcx
    COPY_OCTETS                             ; nothing left when the input was all whole frames
    xor     r13d, r13d
.compacted:
    ret
.end:

; -----------------------------------------------------------------------------
; h2_payload: a frame's payload without its padding (RFC 9113 6.1, 6.2).
;   In: r12 = h2 (the current frame). Out: rsi = the payload after the Pad Length octet,
;   ecx = its length without the padding; CF set when the padding is the payload's length or
;   more (a connection error PROTOCOL_ERROR). Clobbers rax and the flags.
; -----------------------------------------------------------------------------
align 16
h2_payload:
    mov     rsi, [r12 + h2.frame_payload]
    mov     ecx, [r12 + h2.frame_length]
    test    dword [r12 + h2.frame_flags], H2_FLAG_PADDED
    jz      .ok
    test    ecx, ecx
    jz      .bad                            ; no room even for the Pad Length octet
    movzx   eax, byte [rsi]
    inc     rsi
    dec     ecx
    cmp     eax, ecx
    ja      .bad
    sub     ecx, eax
.ok:
    clc
    ret
.bad:
    stc
    ret

; -----------------------------------------------------------------------------
; h2_settings: a SETTINGS frame (RFC 9113 6.5): the peer's parameters, then an ACK.
;   SETTINGS_INITIAL_WINDOW_SIZE changes every active stream's send window by the change
;   (RFC 9113 6.9.2). A frame may repeat it (up to 2,730 times in 16 KiB), and applying each one
;   to every stream cost 2,730 x 100 window updates for one frame: the abuse RFC 9113 10.5
;   names ("changing the same setting multiple times in the same frame"). The parameters are
;   still processed in order, with the same outcome as applying them one by one: each value is
;   checked at once against the largest stream window before the frame plus the change so far
;   (a window past 2^31 - 1 at any step is a FLOW_CONTROL_ERROR, RFC9113-6.9.2-3.1#2, ahead of
;   any later parameter's error). Only the frame's net change is applied, once per stream. The
;   waiting bodies resume (h2_resume) only when the windows grew. The cost is linear in the
;   frame and the streams, and where there are streams the frame is a glitch for it: a client changes its window a few times, not ten thousand.
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
S_OLD       equ 0       ; the peer's INITIAL_WINDOW_SIZE before the frame (zero-extended)
S_MAX       equ 8       ; the largest active stream's send window before the frame (signed)
S_SEEN      equ 16      ; 1 once the frame had an INITIAL_WINDOW_SIZE (S_MAX computed)
S_FRAME     equ 32      ; three pushes + 32: rsp stays 16-byte aligned for the calls

align 16
h2_settings:
    push    r13
    push    r14
    push    r15
    sub     rsp, S_FRAME
    cmp     dword [r12 + h2.frame_stream], 0
    jne     .protocol_error
    mov     eax, [r12 + h2.frame_length]
    test    dword [r12 + h2.frame_flags], H2_FLAG_ACK
    jz      .parameters
    test    eax, eax                        ; an ACK carries nothing (RFC9113-6.5-3.2.1)
    jnz     .frame_size_error
    ; The client goes by our SETTINGS from here on: a table of less than HTTP/2's own is no larger any more (RFC 9113 4.3.1). (There is one SETTINGS
    ; frame of ours, so one ACK; another changes nothing.)
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     esi, [rax + server.h2 + httpasm_h2_limits.table]
    mov     rdi, [r12 + h2.decoder]
    call    httpasm_hpack_decoder_limit
    jmp     .out
.parameters:
    xor     edx, edx
    mov     ecx, 6
    div     ecx
    test    edx, edx
    jnz     .frame_size_error               ; not whole 6-octet parameters
    mov     r13, [r12 + h2.frame_payload]
    mov     r14d, eax                       ; parameters left
    mov     eax, [r12 + h2.peer_window]
    mov     [rsp + S_OLD], rax
    mov     qword [rsp + S_SEEN], 0
.parameter:
    test    r14d, r14d
    jz      .acknowledge
    movzx   eax, word [r13]
    xchg    al, ah                          ; the identifier
    mov     r15d, [r13 + 2]
    bswap   r15d                            ; the value
    add     r13, 6
    dec     r14d
    cmp     eax, H2_SETTINGS_HEADER_TABLE_SIZE
    je      .table_size
    cmp     eax, H2_SETTINGS_ENABLE_PUSH
    je      .enable_push
    cmp     eax, H2_SETTINGS_INITIAL_WINDOW_SIZE
    je      .initial_window
    cmp     eax, H2_SETTINGS_MAX_FRAME_SIZE
    je      .max_frame
    cmp     eax, H2_SETTINGS_MAX_CONCURRENT_STREAMS
    je      .max_streams
    jmp     .parameter                      ; others (and unknown ones) need nothing here
.table_size:
    mov     rdi, [r12 + h2.encoder]         ; the encoder follows, and signals it next block,
    mov     esi, r15d
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     eax, [rax + server.h2_own_table]
    cmp     esi, eax
    cmova   esi, eax                        ; up to what the server allows itself
    call    httpasm_hpack_encoder_limit
    jmp     .parameter
.enable_push:
    cmp     r15d, 1
    ja      .protocol_error                 ; 0 or 1 only (RFC9113-6.5.2-2.4.1)
    ; (M4 step 8) Kept: 0 stops this side's promises from the frame on (h2_promise) - applied
    ; before this frame's ACK goes, so no PUSH_PROMISE ever follows the ACK of a 0, after which
    ; the client may take one as a connection error (RFC9113-6.5.2-2.4.1, 6.6). Promises made
    ; before stand: their streams are answered as promised (the client resets those it wants not).
    mov     [r12 + h2.push_enabled], r15d
    jmp     .parameter
.max_streams:
    ; (M4 step 8) The client's limit on the streams this side opens - pushed ones (RFC 9113
    ; 5.1.2, 8.4.2): new promises stop at it (h2_promise counts the promised ones too); a lower
    ; value than the streams open closes none (5.1.2: they finish).
    mov     [r12 + h2.peer_streams], r15d
    jmp     .parameter
.initial_window:
    cmp     r15d, H2_MAX_WINDOW
    ja      .flow_control_error             ; past 2^31 - 1 (RFC9113-6.5.2-2.8.1)
    cmp     qword [rsp + S_SEEN], 0
    jne     .largest_known
    ; The frame's first one: every stream is looked at for it, here and below. That is a glitch (h2_glitch), and another for every 128 of them. Or these 15 octets, sent again and again, would
    ; keep a worker as busy as 240 of PINGs do, with a hundred streams open (tests/native/floods.c, settings-walks), and the more there are the longer.
    mov     esi, [r12 + h2.stream_count]
    test    esi, esi
    jz      .walk
    shr     esi, 7
    inc     esi
    call    h2_glitches
    test    eax, eax
    jnz     .out                            ; the budget is spent: the connection is ending
.walk:
    ; The largest active stream window, once. With no stream, a value
    ; far below any window: the check below then never fails, and cannot overflow.
    mov     rax, -(1 << 62)
    mov     ecx, [r12 + h2.stream_count]
    mov     r8, [r12 + h2.streams_at]
    xor     edx, edx
.largest:
    cmp     edx, ecx
    jae     .largest_found
    mov     rsi, [r8 + rdx * 8]
    mov     rdi, [rsi + h2stream.send_window]
    cmp     rdi, rax
    cmovg   rax, rdi
    inc     edx
    jmp     .largest
.largest_found:
    mov     [rsp + S_MAX], rax
    mov     qword [rsp + S_SEEN], 1
.largest_known:
    ; Applied one by one, after this value every window would be its own plus (value - old),
    ; and may go negative (RFC 9113 6.9.2); the largest must not pass 2^31 - 1.
    mov     eax, r15d
    sub     rax, [rsp + S_OLD]              ; the change so far, signed (both below 2^31)
    add     rax, [rsp + S_MAX]
    cmp     rax, H2_MAX_WINDOW
    jg      .flow_control_error
    mov     [r12 + h2.peer_window], r15d    ; new streams start from it (h2_new_stream)
    jmp     .parameter
.max_frame:
    cmp     r15d, H2_MIN_FRAME_SIZE
    jb      .protocol_error                 ; 16384 to 2^24 - 1 (RFC9113-6.5.2-2.10.1)
    cmp     r15d, H2_MAX_FRAME_SIZE
    ja      .protocol_error
    mov     [r12 + h2.peer_frame], r15d
    jmp     .parameter
.acknowledge:
    ; The frame's net change to INITIAL_WINDOW_SIZE, once to every active stream (the checks
    ; above proved no window passes 2^31 - 1 at any step).
    xor     r15d, r15d                      ; 1 when the windows grew: bodies may resume
    cmp     qword [rsp + S_SEEN], 0
    je      .windows_done
    mov     eax, [r12 + h2.peer_window]
    sub     rax, [rsp + S_OLD]              ; the net change, signed
    jz      .windows_done
    setg    r15b
    mov     ecx, [r12 + h2.stream_count]
    mov     r8, [r12 + h2.streams_at]
    xor     edx, edx
.stream_window:
    cmp     edx, ecx
    jae     .windows_done
    mov     rsi, [r8 + rdx * 8]
    add     [rsi + h2stream.send_window], rax
    inc     edx
    jmp     .stream_window
.windows_done:
    mov     edi, H2_SETTINGS
    mov     esi, H2_FLAG_ACK
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    call    h2_control_frame                ; (without memory for it the connection ends)
    cmp     dword [r12 + h2.state], H2S_SETTINGS
    jne     .resume
    mov     dword [r12 + h2.state], H2S_OPEN
.resume:
    test    r15d, r15d
    jz      .out                            ; no window grew: nothing waiting can move
    call    h2_resume
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
    jmp     .out
.flow_control_error:
    mov     edi, H2_FLOW_CONTROL_ERROR
    call    h2_connection_error
.out:
    add     rsp, S_FRAME
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_ping: PING (RFC 9113 6.7): answered with an ACK carrying the same 8 octets. An ACK of the
; graceful stop's own PING marks the notice acknowledged (H2F_NOTICE_ACKED).
;   Where the server takes them for use (HTTPASM_H2_PING_IS_ACTIVITY), one begins the time anew that an idle connection has, and the ACK of one of ours does as well: as on Kestrel, so a
; client that pings keeps its connection for as long as it likes, and so does every client that the server pings.
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_ping:
    sub     rsp, 8
    cmp     dword [r12 + h2.frame_stream], 0
    jne     .protocol_error
    cmp     dword [r12 + h2.frame_length], 8
    jne     .frame_size_error
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    test    dword [rax + server.h2 + httpasm_h2_limits.flags], HTTPASM_H2_PING_IS_ACTIVITY
    jz      .no_activity
    mov     rdi, rbx
    mov     esi, CK_IDLE
    call    ha_clock_start
.no_activity:
    test    dword [r12 + h2.frame_flags], H2_FLAG_ACK
    jnz     .ack
    mov     edi, H2_PING
    mov     esi, H2_FLAG_ACK
    xor     edx, edx
    mov     rcx, [r12 + h2.frame_payload]
    mov     r8d, 8
    call    h2_control_frame                ; (without memory for it the connection ends)
    jmp     .out
.ack:
    ; The graceful stop's PING (ha_h2_notice): its ACK, after the
    ; notice, is the round trip the stop waits for. Any other ACK is ignored (RFC 9113 6.7
    ; leaves unsolicited ACKs without effect), that of the PING behind a silence too: it is a frame, and no more is asked for (ha_h2_expire).
    test    dword [r12 + h2.flags], H2F_NOTICE
    jz      .out
    mov     rax, [r12 + h2.frame_payload]
    mov     rax, [rax]
    cmp     rax, [rel s_stop_ping]
    jne     .out
    or      dword [r12 + h2.flags], H2F_NOTICE_ACKED
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_goaway: GOAWAY (RFC 9113 6.8): the peer opens no more streams; the connection closes once
; the active ones are done (ha_h2_process checks after each batch).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_goaway:
    sub     rsp, 8
    cmp     dword [r12 + h2.frame_stream], 0
    jne     .protocol_error
    cmp     dword [r12 + h2.frame_length], 8
    jb      .frame_size_error               ; last-stream-id and error code at least
    or      dword [r12 + h2.flags], H2F_GOAWAY_RECEIVED
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_priority: PRIORITY (RFC 9113 6.3). The priority scheme is deprecated and not acted on, but
; the frame is checked; it never opens a stream (RFC 9113 5.1.1: only HEADERS does). Every
; PRIORITY frame is a glitch (h2_glitch): it costs work and moves nothing (CVE-2019-9513
; shuffled priorities endlessly; nghttp2 counts each frame too).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_priority:
    sub     rsp, 8
    mov     edi, [r12 + h2.frame_stream]
    test    edi, edi
    jz      .protocol_error
    cmp     dword [r12 + h2.frame_length], 5
    jne     .frame_size_error
    mov     rax, [r12 + h2.frame_payload]
    mov     eax, [rax]
    bswap   eax
    and     eax, 0x7FFFFFFF
    cmp     eax, edi
    je      .self                           ; a stream cannot depend on itself (RFC 9113 5.3.1)
    call    h2_glitch                       ; a valid one: the budget's (an invalid one's error
    jmp     .out                            ; below is a glitch of its own)
.self:
    mov     esi, H2_PROTOCOL_ERROR
    call    h2_peer_stream_error
    jmp     .out
.frame_size_error:
    mov     esi, H2_FRAME_SIZE_ERROR        ; a stream error (RFC9113-6.3-6.2)
    call    h2_peer_stream_error
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_rst_stream: RST_STREAM (RFC 9113 6.4): the stream closes, as reset by the peer. Reset
; storms are refused (CVE-2023-44487): h2_count_reset's rule, shared with the resets the peer
; provokes (h2_peer_stream_error).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_rst_stream:
    sub     rsp, 8
    mov     edi, [r12 + h2.frame_stream]
    test    edi, edi
    jz      .protocol_error
    cmp     dword [r12 + h2.frame_length], 4
    jne     .frame_size_error
    call    h2_find
    test    rax, rax
    jnz     .active
    mov     edi, [r12 + h2.frame_stream]
    call    h2_idle
    jc      .protocol_error                 ; idle: never opened (RFC 9113 5.1)
    jmp     .out                            ; closed already: nothing to do
.active:
    ; (M4 step 8) A client's reset of a stream this side promised is its refusal of the push
    ; (RFC 9113 8.4.2: CANCEL or REFUSED_STREAM, e.g. for a resource it holds already): what
    ; clients do, no flood - it frees a slot of this side's pushes, never one of the client's
    ; own streams, so the rapid-reset rule does not count it.
    mov     ecx, [rax + h2stream.flags]
    mov     [rsp], ecx                      ; (read before the close: the stream may be freed)
    mov     rdi, rax
    mov     esi, H2C_PEER_RESET
    call    h2_close
    test    dword [rsp], HSF_PUSHED
    jnz     .out
    call    h2_count_reset                  ; ENHANCE_YOUR_CALM past the rule: nothing follows
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_window_update_frame: WINDOW_UPDATE (RFC 9113 6.9): this side may send more, on the
; connection (stream 0) or one stream; waiting response bodies resume.
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_window_update_frame:
    sub     rsp, 8
    cmp     dword [r12 + h2.frame_length], 4
    jne     .frame_size_error
    mov     rax, [r12 + h2.frame_payload]
    mov     esi, [rax]
    bswap   esi
    and     esi, 0x7FFFFFFF                 ; the increment
    mov     edi, [r12 + h2.frame_stream]
    test    edi, edi
    jnz     .stream
    test    esi, esi
    jz      .protocol_error                 ; 0 on the connection: a connection error
    add     [r12 + h2.send_window], rsi
    cmp     qword [r12 + h2.send_window], H2_MAX_WINDOW
    jg      .flow_control_error
    ; Only content that waits for the connection's window can move now. Clients send these as they read, most of the time with nothing waiting.
    call    h2_resume_held
    jmp     .out
.stream:
    push    rsi                             ; the increment, across h2_find (which calls nothing)
    call    h2_find
    pop     rsi
    test    rax, rax
    jnz     .active
    mov     edi, [r12 + h2.frame_stream]
    call    h2_idle                         ; (keeps esi, the increment)
    jc      .protocol_error                 ; idle (RFC 9113 5.1)
    jmp     .out                            ; closed: frames in flight are fine
.active:
    mov     edi, [rax + h2stream.id]
    test    esi, esi
    jz      .stream_protocol_error          ; 0 on a stream: a stream error
    add     [rax + h2stream.send_window], rsi
    cmp     qword [rax + h2stream.send_window], H2_MAX_WINDOW
    jg      .stream_flow_control_error
    mov     rdi, rax
    call    h2_send_data
    jmp     .out
.stream_protocol_error:
    mov     esi, H2_PROTOCOL_ERROR          ; CVE-2025-8671's favorite: a reset the server
    call    h2_peer_stream_error            ; sends on a stream whose answer may be in progress
    jmp     .out
.stream_flow_control_error:
    mov     esi, H2_FLOW_CONTROL_ERROR
    call    h2_peer_stream_error
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
    jmp     .out
.flow_control_error:
    mov     edi, H2_FLOW_CONTROL_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_headers: HEADERS (RFC 9113 6.2): a new stream's request head, or an open stream's trailers.
; The field block is classified here, decoded when whole (here, or after its CONTINUATIONs).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_headers:
    push    r13
    push    r14
    push    r15
    mov     r13d, [r12 + h2.frame_stream]
    test    r13d, r13d
    jz      .protocol_error
    call    h2_payload                      ; rsi, ecx: without padding
    jc      .protocol_error
    mov     r15d, [r12 + h2.frame_flags]    ; END_STREAM, and H2B_* below
    ; HTTPS: a HEADERS frame that began in 0-RTT data makes its request early (RFC 8470: the
    ; head began in replayable data), whatever its CONTINUATIONs bring after the handshake
    cmp     qword [rbx + conn.tls], 0
    je      .early_known
    push    rsi
    push    rcx                             ; (two pushes: still aligned)
    mov     rax, [r12 + h2.frame_payload]   ; the frame's payload, its header just before
    sub     rax, [rbx + conn.rbuf]
    lea     rsi, [rax - H2_FRAME_HEADER]    ; the frame's offset in the input
    mov     rdi, rbx
    call    ha_tls_early                    ; (clobbers rax, rcx)
    pop     rcx
    pop     rsi
    test    eax, eax
    jz      .early_known
    or      r15d, H2B_EARLY
.early_known:
    test    r15d, H2_FLAG_PRIORITY
    jz      .no_priority
    cmp     ecx, 5
    jb      .frame_size_error
    mov     eax, [rsi]
    bswap   eax
    and     eax, 0x7FFFFFFF
    cmp     eax, r13d
    jne     .priority_done
    or      r15d, H2B_SELF_DEPENDENT        ; a stream error, after the block is decoded
.priority_done:
    add     rsi, 5
    sub     ecx, 5
.no_priority:
    mov     [r12 + h2.frame_payload], rsi   ; the fragment, from here on
    mov     [r12 + h2.frame_length], ecx

    ; What the block will be.
    test    r13d, 1
    jz      .protocol_error                 ; a client's streams are odd (RFC 9113 5.1.1)
    mov     edi, r13d
    call    h2_find
    test    rax, rax
    jz      .not_active
    mov     r14d, H2K_CLOSED                ; half-closed (remote): STREAM_CLOSED (RFC 9113 5.1)
    test    dword [rax + h2stream.flags], HSF_END_RECEIVED
    jnz     .classified
    mov     r14d, H2K_TRAILERS              ; trailers: they must end the stream (RFC9113-8.1-2.4)
    jmp     .classified
.not_active:
    cmp     r13d, [r12 + h2.last_stream]
    ja      .new_stream
    mov     edi, r13d
    call    h2_closed_how
    cmp     eax, H2C_NORMAL
    je      .stream_closed                  ; a connection error STREAM_CLOSED (RFC 9113 5.1)
    mov     r14d, H2K_CLOSED                ; reset by the peer: a stream error
    cmp     eax, H2C_PEER_RESET
    je      .classified
    mov     r14d, H2K_DISCARD               ; reset by this side: in flight, ignored
    cmp     eax, H2C_RESET
    je      .classified
    jmp     .protocol_error                 ; lower than one opened before (RFC9113-5.1.1-2)
.new_stream:
    mov     [r12 + h2.last_stream], r13d
    inc     qword [r12 + h2.opened]
    mov     r14d, H2K_DISCARD               ; this side is leaving: new streams are not served
    test    dword [r12 + h2.flags], H2F_GOAWAY_RECEIVED
    jnz     .classified
    mov     r14d, H2K_REFUSE
    ; Past MAX_CONCURRENT_STREAMS (RFC 9113 5.1.2), the client's own streams counted: (M4 step 8)
    ; the streams this side promised share the table, in room of their own (HA_H2_PUSHES).
    mov     eax, [r12 + h2.stream_count]
    sub     eax, [r12 + h2.pushes]
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.server]
    cmp     eax, [rcx + server.h2 + httpasm_h2_limits.max_streams]
    jae     .classified
    mov     edi, r13d
    call    h2_new_stream
    test    rax, rax
    jz      .internal_error
    mov     r14d, H2K_REQUEST
.classified:
    test    dword [r12 + h2.frame_flags], H2_FLAG_END_HEADERS
    jz      .open_block
    ; The whole block is here: decode it in place.
    mov     edi, r14d
    mov     esi, r15d
    mov     edx, r13d
    mov     rcx, [r12 + h2.frame_payload]
    mov     r8d, [r12 + h2.frame_length]
    call    h2_block_done
    jmp     .out
.open_block:
    ; CONTINUATIONs follow: keep the fragment.
    mov     [r12 + h2.block_stream], r13d
    mov     [r12 + h2.block_kind], r14d
    mov     [r12 + h2.block_flags], r15d
    mov     dword [r12 + h2.block_frames], 0
    mov     qword [r12 + h2.block_length], 0
    H2_CLOCK rax, rcx
    mov     [r12 + h2.block_since], rax     ; its client owes the rest from here on
    mov     esi, CK_HEAD
    call    h2_due
    call    h2_block_append
    jmp     .out
.stream_closed:
    mov     edi, H2_STREAM_CLOSED
    call    h2_connection_error
    jmp     .out
.internal_error:
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error
    jmp     .out
.frame_size_error:
    mov     edi, H2_FRAME_SIZE_ERROR
    call    h2_connection_error
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_continuation: CONTINUATION (RFC 9113 6.10): the next fragment of the open field block
; (ha_h2_process already refused any other frame, or another stream, while a block is open).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_continuation:
    sub     rsp, 8
    cmp     dword [r12 + h2.block_stream], 0
    je      .protocol_error                 ; no HEADERS before it (RFC 9113 6.10)
    inc     dword [r12 + h2.block_frames]
    cmp     dword [r12 + h2.block_frames], HA_H2_MAX_CONTINUATIONS
    ja      .calm                           ; a CONTINUATION flood (CVE-2024-27316)
    call    h2_block_append
    test    dword [r12 + h2.flags], H2F_CLOSING
    jnz     .out
    test    dword [r12 + h2.frame_flags], H2_FLAG_END_HEADERS
    jz      .out
    ; The block is whole.
    mov     edx, [r12 + h2.block_stream]
    mov     dword [r12 + h2.block_stream], 0
    mov     edi, [r12 + h2.block_kind]
    mov     esi, [r12 + h2.block_flags]
    mov     rcx, [r12 + h2.block]
    mov     r8, [r12 + h2.block_length]
    call    h2_block_done
    jmp     .out
.calm:
    mov     edi, H2_ENHANCE_YOUR_CALM
    call    h2_connection_error
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_block_append: the current frame's fragment onto the open field block. A block past twice
; max_head octets cannot be kept, and must not be skipped (HPACK would fall out of step): the
; connection closes with ENHANCE_YOUR_CALM.
;   In: rbx = conn, r12 = h2 (frame_payload/length: the fragment). Clobbers caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h2_block_append:
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13d, [r12 + h2.frame_length]
    mov     r14, [r12 + h2.block_length]
    add     r14, r13                        ; the block's octets after this fragment
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     eax, [rax + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    eax, eax
    cmovz   eax, ecx
    shl     rax, 1
    cmp     r14, rax
    ja      .calm
    cmp     r14, [r12 + h2.block_cap]
    jbe     .room
    lea     rsi, [r14 + 4096]
    mov     [r12 + h2.block_cap], rsi
    mov     rdi, [r12 + h2.block]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + h2.block], rax
.room:
    mov     rdi, [r12 + h2.block]
    add     rdi, [r12 + h2.block_length]
    mov     rsi, [r12 + h2.frame_payload]
    mov     ecx, r13d
    COPY_OCTETS                             ; an empty fragment (a CONTINUATION flood's)
    mov     [r12 + h2.block_length], r14
    jmp     .out
.no_memory:
    mov     qword [r12 + h2.block_cap], 0
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error
    jmp     .out
.calm:
    mov     edi, H2_ENHANCE_YOUR_CALM
    call    h2_connection_error
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_new_stream: a new active stream, its windows set from both sides' settings, with room behind it for its request's head and its answer (exchange.room).
;   In: rbx = conn, r12 = h2, edi = id. Out: rax = the stream, or 0 (no memory).
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_new_stream:
    push    r13
    mov     r13d, edi
    call    h2_room
    test    eax, eax
    jnz     .no_room
    mov     rdi, [rbx + conn.worker]
    call    ha_h2_stream_take
    test    rax, rax
    jz      .out
    pxor    xmm0, xmm0                      ; the stream is all 0 but for what follows; its room is as it came
    xor     ecx, ecx
.clear:
    movdqu  [rax + rcx], xmm0
    movdqu  [rax + rcx + 16], xmm0
    add     ecx, 32
    cmp     ecx, h2stream_size
    jb      .clear
    lea     rcx, [rax + h2stream_size]
    mov     [rax + h2stream.exchange + exchange.room], rcx
    lea     ecx, [rdx - h2stream_size]
    mov     [rax + h2stream.exchange + exchange.room_octets], ecx
    xor     ecx, ecx
    cmp     edx, HA_H2_STREAM_LARGE
    sete    cl
    shl     ecx, HSF_LARGE_BIT
    mov     [rax + h2stream.flags], ecx     ; (which of the worker's stacks it goes back to)
    mov     [rax + h2stream.id], r13d
    mov     [rax + h2stream.conn], rbx
    mov     rdx, [rbx + conn.worker]
    mov     ecx, [r12 + h2.peer_window]
    mov     [rax + h2stream.send_window], rcx
    mov     rdx, [rdx + worker.server]
    mov     ecx, [rdx + server.h2 + httpasm_h2_limits.stream_window]
    mov     [rax + h2stream.recv_window], rcx
    mov     r13, rax
    mov     rdi, rax
    call    h2_enter
    mov     rax, r13
.out:
    pop     r13
    ret
.no_room:
    xor     eax, eax
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_block_done: a whole field block. It is decoded whatever it is (HPACK stays in step with
; the peer's encoder: RFC 9113 4.3), then acted on by kind.
;   In: rbx = conn, r12 = h2, edi = H2K_*, esi = the HEADERS' flags and H2B_*, edx = stream id,
;   rcx = the block, r8 = its length. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
B_OUTPUT    equ 0       ; httpasm_hpack_output (48 octets)
B_KIND      equ 48
B_FLAGS     equ 52
B_ID        equ 56
B_FRAME     equ 72      ; four pushes + 72: aligned

align 16
h2_block_done:
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, B_FRAME
    mov     [rsp + B_KIND], edi
    mov     [rsp + B_FLAGS], esi
    mov     [rsp + B_ID], edx
    mov     r14, rcx
    mov     r15, r8
    ; Decode into the worker's scratch.
    mov     rax, [rbx + conn.worker]
    mov     rdx, [rax + worker.h2_fields]
    mov     [rsp + B_OUTPUT + httpasm_hpack_output.fields], rdx
    mov     rdx, [rax + worker.h2_space]
    mov     [rsp + B_OUTPUT + httpasm_hpack_output.space], rdx
    mov     rax, [rax + worker.server]
    mov     edx, [rax + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    edx, edx
    cmovz   edx, ecx
    mov     [rsp + B_OUTPUT + httpasm_hpack_output.space_size], rdx
    mov     edx, [rax + server.limits + httpasm_h1_limits.max_fields]
    mov     ecx, HA_H1_DEFAULT_MAX_FIELDS
    test    edx, edx
    cmovz   edx, ecx
    mov     [rsp + B_OUTPUT + httpasm_hpack_output.max_fields], edx
    mov     rdi, [r12 + h2.decoder]
    mov     rsi, r14
    mov     rdx, r15
    lea     rcx, [rsp + B_OUTPUT]
    call    httpasm_hpack_decode
    test    rax, rax
    js      .compression_error              ; the decoder's table cannot be trusted any more
    mov     rbp, rax                        ; 1: it did not fit the scratch

    mov     eax, [rsp + B_KIND]
    cmp     eax, H2K_DISCARD
    je      .out
    cmp     eax, H2K_REFUSE
    je      .refuse
    cmp     eax, H2K_CLOSED
    je      .closed
    mov     edi, [rsp + B_ID]
    call    h2_find
    test    rax, rax
    jz      .out                            ; gone meanwhile
    mov     r13, rax
    cmp     dword [rsp + B_KIND], H2K_TRAILERS
    je      .trailers

    ; A request head.
    test    dword [rsp + B_FLAGS], H2B_SELF_DEPENDENT
    jnz     .malformed                      ; a priority error (RFC 9113 5.3.1), not a bad message: reset only
    test    rbp, rbp
    jnz     .too_large
    mov     rdi, [rsp + B_OUTPUT + httpasm_hpack_output.fields]
    mov     esi, [rsp + B_OUTPUT + httpasm_hpack_output.count]
    lea     rdx, [r13 + h2stream.request]
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     ecx, [rax + server.limits + httpasm_h1_limits.flags]
    call    httpasm_h2_request
    cmp     eax, -HTTPASM_ERROR_EXPECT
    je      .expectation_failed
    test    eax, eax
    jnz     .bad_request                    ; 400, then the reset (h2_bad_request)
    lea     rdi, [rsp + B_OUTPUT]
    lea     rsi, [r13 + h2stream.request]
    mov     rdx, [rbx + conn.worker]
    mov     rdx, [rdx + worker.server]
    mov     r9d, [rdx + server.limits + httpasm_h1_limits.max_h2_field]
    call    ha_head_judge
    mov     esi, eax
    test    eax, eax
    jnz     .refusal                        ; 414, 431
    test    dword [rsp + B_FLAGS], H2B_EARLY
    jz      .not_early
    or      dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA
.not_early:
    lea     rdi, [rsp + B_OUTPUT]
    mov     rsi, r13
    call    h2_keep_head                    ; into the stream's own memory, cookies joined
    test    eax, eax
    jnz     .internal_error
    test    dword [rsp + B_FLAGS], H2_FLAG_END_STREAM
    jz      .body_follows
    or      dword [r13 + h2stream.flags], HSF_END_RECEIVED
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .dispatch
    cmp     qword [r13 + h2stream.request + httpasm_request.content_length], 0
    jne     .bad_request                    ; content-length promised DATA that never comes
.dispatch:
    mov     rdi, r13
    call    h2_dispatch
    jmp     .out
.body_follows:
    H2_CLOCK rax, rcx
    mov     [r13 + h2stream.moved_since], rax   ; its client owes the content from here on (.moved is 0 since the stream was made)
    mov     esi, CK_BODY
    call    h2_due
    ; A declared body past max_body: 413 now, then RST_STREAM(NO_ERROR) (RFC 9113 8.1).
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .continue_check
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     rax, [rax + server.max_body]
    cmp     [r13 + h2stream.request + httpasm_request.content_length], rax
    ja      .body_too_large
.continue_check:
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .out
    mov     rdi, r13
    call    h2_continue                     ; 100 (Continue): the client may send the body
    jmp     .out

.trailers:
    test    rbp, rbp
    jnz     .trailers_too_large
    test    dword [rsp + B_FLAGS], H2_FLAG_END_STREAM
    jz      .malformed                      ; a second HEADERS must end the stream
    mov     rdi, [rsp + B_OUTPUT + httpasm_hpack_output.fields]
    mov     esi, [rsp + B_OUTPUT + httpasm_hpack_output.count]
    call    httpasm_h2_trailers
    test    eax, eax
    jnz     .malformed
    lea     rdi, [rsp + B_OUTPUT]
    lea     rsi, [r13 + h2stream.request]
    mov     rdx, [rbx + conn.worker]
    mov     rdx, [rdx + worker.server]
    mov     r9d, [rdx + server.limits + httpasm_h1_limits.max_h2_field]
    call    ha_head_judge
    test    eax, eax
    jnz     .trailers_too_large
    lea     rdi, [rsp + B_OUTPUT]
    mov     rsi, r13
    call    h2_keep_tail
    test    eax, eax
    jnz     .internal_error
    or      dword [r13 + h2stream.flags], HSF_END_RECEIVED
    mov     rdi, r13
    call    h2_body_ended
    jmp     .out

.trailers_too_large:
    ; (M4 step 8c) A trailer section past a limit on a stream answered early (413, 414, 417, 431 went out before the
    ; request ended: HSF_ANSWERED - nothing is dispatched before END_STREAM, so an answered stream still reading is
    ; an early one) is not answered 431 again: a second final HEADERS breaks RFC 9113 8.1, and the second answer's
    ; body replaced the first's waiting copy, which was lost - the leak LeakSanitizer found at the end of 8c's
    ; two-hour run of the server fuzzer. It ends the request (END_STREAM: h2_body_ended closes the stream once the
    ; early answer is out too) or breaks it (no END_STREAM: malformed, as any trailers without it), dropped either
    ; way: its block was decoded, so the tables stay in step.
    test    dword [r13 + h2stream.flags], HSF_ANSWERED
    jz      .too_large
    test    dword [rsp + B_FLAGS], H2_FLAG_END_STREAM
    jz      .malformed
    or      dword [r13 + h2stream.flags], HSF_END_RECEIVED
    mov     rdi, r13
    call    h2_body_ended
    jmp     .out
.too_large:
    mov     esi, 431                        ; the field section past max_head (RFC9113-10.5.1-4)
    jmp     .refusal
.body_too_large:
    mov     esi, 413
    jmp     .refusal
.expectation_failed:
    mov     esi, 417
.refusal:
    ; A refusal the peer earned is a glitch (h2_glitch): a stream of oversized heads costs
    ; their decoding and an answer each, and moves nothing.
    mov     [rsp + B_KIND], esi             ; the status, across the call (the kind is used up)
    call    h2_glitch
    test    eax, eax
    jnz     .out
    mov     rdi, r13
    mov     esi, [rsp + B_KIND]
    call    h2_error_response
    jmp     .out
.bad_request:
    mov     rdi, r13                        ; a malformed request head: 400, then RST_STREAM(PROTOCOL_ERROR)
    call    h2_bad_request
    jmp     .out
.malformed:
    mov     edi, [rsp + B_ID]               ; RFC9113-8.1.1-3: a stream error PROTOCOL_ERROR
    mov     esi, H2_PROTOCOL_ERROR
    call    h2_peer_stream_error
    jmp     .out
.refuse:
    mov     edi, [rsp + B_ID]               ; past SETTINGS_MAX_CONCURRENT_STREAMS
    mov     esi, H2_REFUSED_STREAM
    call    h2_peer_stream_error
    jmp     .out
.closed:
    mov     edi, [rsp + B_ID]
    mov     esi, H2_STREAM_CLOSED
    call    h2_peer_stream_error
    jmp     .out
.internal_error:
    mov     edi, [rsp + B_ID]
    mov     esi, H2_INTERNAL_ERROR
    call    h2_stream_error
    jmp     .out
.compression_error:
    mov     edi, H2_COMPRESSION_ERROR
    call    h2_connection_error
.out:
    add     rsp, B_FRAME
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_keep_head: a decoded request head into its stream's block, or one of its own (h2stream.head) where that has too little room: the records, then the strings
; that are not the static table's, every pointer moved with them, several cookie fields joined into one
; (RFC9113-8.2.3-4). h2_keep_tail: decoded trailers into h2stream.tail (no cookies), their count in
; h2stream.trailer_count. One text with HTTP/3's (internal/keep.inc, M4 step 7c), whose macros say each function's
; contract: In rdi = the httpasm_hpack_output (scratch), rsi = the stream; Out eax = 0 or -ENOMEM.
; -----------------------------------------------------------------------------
HA_KEEP_HEAD h2_keep_head, h2stream.request, h2stream.head, h2stream.exchange
HA_KEEP_TAIL h2_keep_tail, h2stream.trailer_count, h2stream.tail

; -----------------------------------------------------------------------------
; h2_data: DATA (RFC 9113 6.1): a request's body. The whole frame, padding included, counts
; against both receive windows; the octets go back with WINDOW_UPDATE once half a window was
; consumed. A frame on a stream that cannot take it is still counted on the connection. (M4
; step 8c) A stream answered early takes the rest of its body unread, counted, never answered
; again - each frame past max_body a glitch, as the 413 it earned before (.unread).
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_data:
    push    r13
    push    r14
    push    r15
    mov     edi, [r12 + h2.frame_stream]
    test    edi, edi
    jz      .protocol_error
    call    h2_payload
    jc      .protocol_error
    mov     r14, rsi                        ; the data
    mov     r15d, ecx                       ; its octets
    ; A DATA frame with no data that ends nothing is a glitch (h2_glitch): legal, and useless
    ; (CVE-2019-9518 floods them; an empty one with END_STREAM ends a request, and is not).
    test    r15d, r15d
    jnz     .not_empty
    test    dword [r12 + h2.frame_flags], H2_FLAG_END_STREAM
    jnz     .not_empty
    call    h2_glitch
    test    eax, eax
    jnz     .out                            ; the budget is spent: the connection is ending
.not_empty:
    ; The connection's window.
    mov     eax, [r12 + h2.frame_length]
    cmp     rax, [r12 + h2.recv_window]
    ja      .flow_control_error
    sub     [r12 + h2.recv_window], rax
    add     [r12 + h2.recv_unacked], rax
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.server]
    mov     ecx, [rcx + server.h2 + httpasm_h2_limits.connection_window]
    shr     ecx, 1
    cmp     [r12 + h2.recv_unacked], rcx
    jb      .connection_window_ok
    mov     rsi, [r12 + h2.recv_unacked]
    add     [r12 + h2.recv_window], rsi
    mov     qword [r12 + h2.recv_unacked], 0
    xor     edi, edi
    call    h2_window_update
.connection_window_ok:
    mov     edi, [r12 + h2.frame_stream]
    call    h2_find
    test    rax, rax
    jz      .not_active
    mov     r13, rax
    test    dword [r13 + h2stream.flags], HSF_END_RECEIVED
    jnz     .ended                          ; half-closed (remote): STREAM_CLOSED (RFC 9113 5.1)
    mov     eax, [r12 + h2.frame_length]
    cmp     rax, [r13 + h2stream.recv_window]
    ja      .stream_flow_control_error
    sub     [r13 + h2stream.recv_window], rax
    add     [r13 + h2stream.recv_unacked], rax
    ; Onto the body, within max_body (413 beyond, RFC 9110 15.5.14).
    mov     rax, [r13 + h2stream.body_length]
    add     rax, r15
    test    dword [r13 + h2stream.flags], HSF_ANSWERED
    jnz     .unread                         ; (M4 step 8c) answered early: the rest is taken unread
    add     [r13 + h2stream.moved], r15     ; its pace is judged by this (ha_h2_expire): by content, and not by padding
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.server]
    cmp     rax, [rcx + server.max_body]
    ja      .too_large
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .length_ok
    cmp     rax, [r13 + h2stream.request + httpasm_request.content_length]
    ja      .malformed                      ; more DATA than content-length (RFC9113-8.1.1-3)
.length_ok:
    cmp     rax, [r13 + h2stream.body_cap]
    jbe     .room
    mov     rsi, [r13 + h2stream.body_cap]  ; grow: twice, or what is needed, or the declared
    shl     rsi, 1                          ; length when it is known
    cmp     rsi, rax
    cmovb   rsi, rax
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .grow
    mov     rcx, [r13 + h2stream.request + httpasm_request.content_length]
    cmp     rsi, rcx
    cmovb   rsi, rcx
.grow:
    mov     [r13 + h2stream.body_cap], rsi
    mov     rdi, [r13 + h2stream.body]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r13 + h2stream.body], rax
.room:
    mov     rdi, [r13 + h2stream.body]
    add     rdi, [r13 + h2stream.body_length]
    mov     rsi, r14
    mov     ecx, r15d
    COPY_OCTETS                             ; an empty DATA frame (END_STREAM, or a glitch)
    add     [r13 + h2stream.body_length], r15
    test    dword [r12 + h2.frame_flags], H2_FLAG_END_STREAM
    jz      .more_to_come
    or      dword [r13 + h2stream.flags], HSF_END_RECEIVED
    mov     rdi, r13
    call    h2_body_ended
    jmp     .out
.more_to_come:
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.server]
    mov     ecx, [rcx + server.h2 + httpasm_h2_limits.stream_window]
    shr     ecx, 1
    mov     rsi, [r13 + h2stream.recv_unacked]
    cmp     rsi, rcx
    jb      .out
    test    rsi, rsi
    jz      .out                            ; (a window of one octet, and a frame without any: nothing to give back, and 0 may not be said)
    add     [r13 + h2stream.recv_window], rsi
    mov     qword [r13 + h2stream.recv_unacked], 0
    mov     edi, [r13 + h2stream.id]
    call    h2_window_update
    jmp     .out
.unread:
    ; (M4 step 8c) A stream answered early (413, 417, 431 before its request ended: HSF_ANSWERED - nothing is
    ; dispatched before END_STREAM) takes the rest of its body unread: the refusal needs none of it, and a body past
    ; max_body must not be answered 413 again - until 8c each DATA frame past it was: another final HEADERS on the
    ; stream (RFC 9113 8.1 allows one), the first answer's waiting body (a copy) replaced and lost, the leak 8c's
    ; server fuzzer found. Counted still against a declared content-length (more is malformed whoever answered,
    ; RFC9113-8.1.1-3); its window given back as a kept body's is, so the client can reach its END_STREAM, which ends
    ; the request (h2_body_ended closes the stream once the early answer is out too).
    test    dword [r13 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .unread_counted
    cmp     rax, [r13 + h2stream.request + httpasm_request.content_length]
    ja      .malformed
.unread_counted:
    mov     [r13 + h2stream.body_length], rax
    ; Past max_body each frame is a glitch (h2_glitch), as the 413 it no longer earns was: a client that keeps sending a
    ; body it was told is too large - the window given back each time, the early answer's own held back by the window
    ; it never opens - ends its connection with ENHANCE_YOUR_CALM once the budget is spent, instead of sending forever.
    ; (Going on after the spent budget's GOAWAY would only give a closing connection's peer a window it cannot use:
    ; mutation testing's H2E9 of step 8c, equivalent.)
    mov     rcx, [rbx + conn.worker]
    mov     rcx, [rcx + worker.server]
    cmp     rax, [rcx + server.max_body]
    jbe     .unread_kept
    call    h2_glitch
    test    eax, eax
    jnz     .out                            ; the budget is spent: the connection is ending
.unread_kept:
    test    dword [r12 + h2.frame_flags], H2_FLAG_END_STREAM
    jz      .more_to_come
    or      dword [r13 + h2stream.flags], HSF_END_RECEIVED
    mov     rdi, r13
    call    h2_body_ended
    jmp     .out
.not_active:
    mov     edi, [r12 + h2.frame_stream]
    call    h2_idle                         ; (keeps edi)
    jc      .protocol_error                 ; idle (RFC 9113 5.1)
    call    h2_closed_how
    cmp     eax, H2C_RESET
    je      .out                            ; this side reset it: in flight, ignored
    cmp     eax, H2C_PEER_RESET
    je      .stream_closed_id
    mov     edi, H2_STREAM_CLOSED           ; ended, or never used: a connection error
    call    h2_connection_error
    jmp     .out
.stream_closed_id:
    mov     edi, [r12 + h2.frame_stream]
    mov     esi, H2_STREAM_CLOSED
    call    h2_peer_stream_error
    jmp     .out
.ended:
    ; (M4 step 8) A stream this side promised and has not answered yet is "reserved (local)" -
    ; DATA on it is a connection error PROTOCOL_ERROR (RFC 9113 5.1) -; once its HEADERS went it
    ; is half-closed (remote), as a finished request's stream: STREAM_CLOSED below. (The client
    ; never sends DATA on a pushed stream: RFC 9113 8.4.2.)
    mov     eax, [r13 + h2stream.flags]
    and     eax, HSF_PUSHED | HSF_HEADERS_SENT
    cmp     eax, HSF_PUSHED
    je      .protocol_error
.stream_closed:
    mov     edi, [r13 + h2stream.id]        ; DATA after END_STREAM: the stream may be at its
    mov     esi, H2_STREAM_CLOSED           ; handler (CVE-2025-8671 provokes exactly this)
    call    h2_peer_stream_error
    jmp     .out
.stream_flow_control_error:
    mov     edi, [r13 + h2stream.id]
    mov     esi, H2_FLOW_CONTROL_ERROR
    call    h2_peer_stream_error
    jmp     .out
.malformed:
    mov     edi, [r13 + h2stream.id]
    mov     esi, H2_PROTOCOL_ERROR
    call    h2_peer_stream_error
    jmp     .out
.too_large:
    call    h2_glitch                       ; a refusal the peer earned
    test    eax, eax
    jnz     .out
    mov     rdi, r13
    mov     esi, 413
    call    h2_error_response
    jmp     .out
.no_memory:
    mov     edi, [r13 + h2stream.id]
    mov     esi, H2_INTERNAL_ERROR
    call    h2_stream_error
    jmp     .out
.flow_control_error:
    mov     edi, H2_FLOW_CONTROL_ERROR
    call    h2_connection_error
    jmp     .out
.protocol_error:
    mov     edi, H2_PROTOCOL_ERROR
    call    h2_connection_error
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_body_ended: the request ended (END_STREAM on DATA or trailers): its content-length must
; equal the DATA received (RFC9113-8.1.1-3), then the handler gets it - unless the stream was
; answered early (413, 417, 431): then it closes once that answer is out too, its body unread
; ((M4 step 8c) h2_data's .unread and h2_block_done's .trailers_too_large end it here too).
;   In: rbx = conn, r12 = h2, rdi = stream. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_body_ended:
    sub     rsp, 8
    test    dword [rdi + h2stream.flags], HSF_ANSWERED
    jnz     .answered                       ; an early answer (413, 417, 431) already went out
    test    dword [rdi + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .dispatch
    mov     rax, [rdi + h2stream.body_length]
    cmp     rax, [rdi + h2stream.request + httpasm_request.content_length]
    jne     .malformed
.dispatch:
    call    h2_dispatch
    jmp     .out
.answered:
    ; Both sides are done once the early answer's body is out too.
    test    dword [rdi + h2stream.flags], HSF_END_SENT
    jz      .out
    mov     esi, H2C_NORMAL
    call    h2_close
    jmp     .out
.malformed:
    mov     edi, [rdi + h2stream.id]        ; content-length and the DATA disagree
    mov     esi, H2_PROTOCOL_ERROR
    call    h2_peer_stream_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_dispatch: a whole request goes to the handler, as an exchange with the stream's request,
; body and trailers (under ring delivery it is deferred at once and joins the turn's list
; instead: ha_collect). A deferral counts on the connection (it stays allocated while any
; is outstanding); a handler that returns without an answer gets 500 for its stream only.
;   In: rbx = conn, r12 = h2, rdi = stream. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_dispatch:
    push    r13
    push    r14
    push    r15
    mov     r13, rdi
    lea     r14, [r13 + h2stream.exchange]
    mov     [r14 + exchange.conn], rbx
    mov     [r14 + exchange.stream], r13
    lea     rax, [r13 + h2stream.request]
    mov     [r14 + exchange.request], rax
    mov     rax, [r13 + h2stream.body]
    test    rax, rax
    jnz     .body
    lea     rax, [r13 + h2stream.body]      ; an empty body is still a valid pointer
.body:
    mov     [r14 + exchange.body], rax
    mov     rax, [r13 + h2stream.body_length]
    mov     [r14 + exchange.body_length], rax
    mov     rax, [r13 + h2stream.tail]
    test    rax, rax
    jnz     .trailers
    lea     rax, [r13 + h2stream.tail]      ; no trailers: a valid pointer, count 0
.trailers:
    mov     [r14 + exchange.trailers], rax
    mov     eax, [r13 + h2stream.trailer_count]
    mov     [r14 + exchange.trailer_count], eax
    mov     r15, [rbx + conn.worker]
    mov     r15, [r15 + worker.server]
    cmp     dword [r15 + server.delivery], HA_DELIVER_HANDLER
    jne     .collect
    mov     dword [r14 + exchange.state], X_IN_HANDLER
    or      dword [r13 + h2stream.flags], HSF_DISPATCHED | HSF_IN_HANDLER
    mov     rdi, [r15 + server.context]
    mov     rsi, r14
    call    [r15 + server.handler]
    ; (M4 step 8) The streams the handler promised (httpasm_exchange_push in the handler), each
    ; settled as this exchange is below: answered, deferred, or - left neither - cancelled.
    cmp     qword [r12 + h2.promises], 0
    je      .settled
    call    h2_settle
.settled:
    mov     eax, [r14 + exchange.state]
    cmp     eax, X_DEFERRED
    je      .deferred
    cmp     eax, X_POSTED                   ; answered from another thread before returning
    je      .deferred
    cmp     eax, X_PUSHING                  ; (M4 step 8) deferred, and another thread is pushing
    je      .deferred                       ; on it as the handler returns (a race: X_PUSHING's own)
    cmp     eax, X_UPSTREAM                 ; (phase G) sent to an upstream: answered in its done()
    je      .deferred
    cmp     eax, X_ANSWERING                ; (2027-01-02) deferred, and its answer begun in parts
    je      .deferred
    cmp     eax, X_RESPONDED
    je      .answered
    ; No answer: 500, for this stream only. HSF_IN_HANDLER is still set, so a stream this
    ; finishes is only detached, not freed under this function.
    mov     rdi, r13
    mov     esi, 500
    call    h2_error_response
    mov     dword [r14 + exchange.state], X_RESPONDED
.answered:
    and     dword [r13 + h2stream.flags], ~HSF_IN_HANDLER
    ; Finished while the handler ran: the stream left the active set then; free it now.
    test    dword [r13 + h2stream.flags], HSF_CANCELLED
    jz      .out
    mov     rdi, r13
    call    h2_free_stream
    jmp     .out
.deferred:
    and     dword [r13 + h2stream.flags], ~HSF_IN_HANDLER
    or      dword [r13 + h2stream.flags], HSF_DEFERRED
    inc     dword [rbx + conn.deferred]
    jmp     .out
.collect:
    ; Ring delivery (server.asm's header): deferred by the worker itself, as a handler's
    ; httpasm_exchange_defer would, and published at the turn's end with the turn's others. The
    ; stream and the connection count the deferral first: ha_collect publishes a full list at
    ; once, and an answer given then is only posted, for the turn's end to take.
    mov     dword [r14 + exchange.state], X_DEFERRED
    or      dword [r13 + h2stream.flags], HSF_DISPATCHED | HSF_DEFERRED
    inc     dword [rbx + conn.deferred]
    mov     rdi, [rbx + conn.worker]
    mov     rsi, r14
    call    ha_collect
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_error_response: the server's own answer (413, 417, 431, 500), before or after the request
; ended, explaining itself in one line of text/plain: the status's reason phrase
; (RFC9110-15.5-1#1, 15.6-1#1; HEAD drops it, as ha_h2_respond does for every HEAD). Done
; before the request's end, the stream is then reset with NO_ERROR (RFC 9113 8.1: the client
; should stop sending). Without memory for it the stream is reset with INTERNAL_ERROR: the client
; hears at once that no answer comes (until 2026-12-26 it heard nothing, and waited).
;   In: rbx = conn, r12 = h2, rdi = stream, esi = status. Clobbers every caller-saved register;
;   the stream may be closed then, and freed unless a handler holds it.
; -----------------------------------------------------------------------------
HE_LENGTH   equ 0       ; the body's length (the 7th argument), at [rsp] when called
HE_LOAN     equ 8       ; its loan (the 8th): none
HE_FIELD    equ 16      ; httpasm_field: content-type: text/plain (32)
HE_STREAM   equ 48
HE_STATUS   equ 56
HE_FRAME    equ 72      ; entered at 8 past 16: 72 more leaves rsp aligned for the calls

align 16
h2_error_response:
    sub     rsp, HE_FRAME
    mov     [rsp + HE_STREAM], rdi
    mov     [rsp + HE_STATUS], esi
    mov     edi, esi
    call    ha_status_reason                ; rax = the phrase, edx = its length (0: none)
    mov     r9, rax                         ; the body
    mov     [rsp + HE_LENGTH], rdx          ; edx's write zero-extended rdx
    xor     r8d, r8d                        ; no content-type without content
    mov     [rsp + HE_LOAN], r8
    test    edx, edx
    jz      .respond
    lea     rax, [rel s_content_type]
    mov     [rsp + HE_FIELD + httpasm_field.name], rax
    lea     rax, [rel s_text_plain]
    mov     [rsp + HE_FIELD + httpasm_field.value], rax
    mov     dword [rsp + HE_FIELD + httpasm_field.name_length], 12
    mov     dword [rsp + HE_FIELD + httpasm_field.value_length], 10
    mov     dword [rsp + HE_FIELD + httpasm_field.id], 0    ; id and flags: none
    mov     dword [rsp + HE_FIELD + httpasm_field.reserved], 0
    mov     r8d, 1
.respond:
    lea     rcx, [rsp + HE_FIELD]
    mov     edx, [rsp + HE_STATUS]
    mov     rsi, [rsp + HE_STREAM]
    mov     rdi, rbx
    call    ha_h2_respond
    test    eax, eax
    jz      .out
    mov     rdi, [rsp + HE_STREAM]          ; (nothing of the answer was sent: the stream is as it was)
    mov     edi, [rdi + h2stream.id]
    mov     esi, H2_INTERNAL_ERROR
    call    h2_stream_error
.out:
    add     rsp, HE_FRAME
    ret

; -----------------------------------------------------------------------------
; h2_continue: 100 (Continue) on a stream whose request expects it and whose body has not
; begun (RFC 9110 10.1.1): HEADERS with :status 100, neither ending the stream nor final. The
; block comes from the connection's encoder like every other, so a table size update it owes
; still starts the first block after the change (RFC 7541 4.2). Without memory for it no 100
; goes: a client does not wait for one for ever (RFC 9110 10.1.1), and sends its content.
;   In: rbx = conn, r12 = h2, rdi = stream. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
C_FIELD     equ 0       ; one httpasm_field: ":status: 100"
C_DIGITS    equ 32      ; "100"
C_BLOCK     equ 40      ; the block: at most 12 + 18 + 7 + 3 octets
C_FRAME     equ 96      ; one push + 96: aligned

align 16
h2_continue:
    push    r13
    sub     rsp, C_FRAME
    mov     r13, rdi
    test    dword [r13 + h2stream.flags], HSF_CONTINUE_SENT
    jnz     .out
    or      dword [r13 + h2stream.flags], HSF_CONTINUE_SENT
    mov     dword [rsp + C_DIGITS], '100'
    lea     rax, [rel s_status]
    mov     [rsp + C_FIELD + httpasm_field.name], rax
    lea     rax, [rsp + C_DIGITS]
    mov     [rsp + C_FIELD + httpasm_field.value], rax
    mov     dword [rsp + C_FIELD + httpasm_field.name_length], 7
    mov     dword [rsp + C_FIELD + httpasm_field.value_length], 3
    mov     dword [rsp + C_FIELD + httpasm_field.id], 0
    mov     dword [rsp + C_FIELD + httpasm_field.reserved], 0
    mov     edi, C_FRAME - C_BLOCK
    xor     esi, esi
    call    h2_answer_room                  ; before the encoder's table moves
    test    eax, eax
    jnz     .out
    mov     rdi, [r12 + h2.encoder]
    lea     rsi, [rsp + C_FIELD]
    mov     edx, 1
    lea     rcx, [rsp + C_BLOCK]
    mov     r8d, C_FRAME - C_BLOCK
    call    httpasm_hpack_encode
    test    rax, rax
    jz      .out
    mov     edi, H2_HEADERS
    mov     esi, H2_FLAG_END_HEADERS
    mov     edx, [r13 + h2stream.id]
    lea     rcx, [rsp + C_BLOCK]
    mov     r8, rax
    call    h2_frame_sure
.out:
    add     rsp, C_FRAME
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_bad_request: a request head that breaks HTTP/2's message rules (a field or pseudo-field the
; core's httpasm_h2_request refused, or a content-length that END_STREAM contradicts) gets
; 400 (Bad Request), then RST_STREAM(PROTOCOL_ERROR). Both, because both apply: the SHOULD of
; RFC9113-8.2.1-6 (a 400 where one can be sent; RFC9113-8.1.1-4#1 allows a response before the
; reset) and the MUST of RFC9113-8.1.1-3 (a malformed request is a stream error, which is a
; RST_STREAM, RFC 9113 5.4.2).
;   The 400's HEADERS does not end the stream: when the request ended already, END_STREAM
;   would close the stream, and a closed stream can carry no RST_STREAM (RFC9113-5.1-7.14.3);
;   the reset is what tells the client its request was malformed, and it comes last. The
;   response holds :status and the worker's date (RFC 9110 6.6.1: a 4xx carries Date), encoded
;   by the connection's encoder like every block, so the HPACK tables stay in step.
;   Not for trailers or DATA (there the 400 may contradict an answer in progress, and
;   RFC9113-8.2.1-6 itself exempts trailers): those get the reset alone (h2_peer_stream_error).
;   So does a request whose 400 finds no memory: the 400 is the SHOULD of the two.
;   The reset is h2_peer_stream_error's: a glitch, and one more reset for the rapid-reset
;   rule, so a stream of malformed requests ends the connection like any other reset storm;
;   when it does, the 400 is followed by the GOAWAY instead of the RST_STREAM.
;   In: rbx = conn, r12 = h2, rdi = stream (active, not dispatched). Clobbers every caller-saved
;   register; the stream is closed (reset) afterwards, and freed unless a handler holds it.
; -----------------------------------------------------------------------------
BR_STATUS   equ 0       ; httpasm_field: ":status: 400"
BR_DATE     equ 32      ; httpasm_field: "date: <the worker's IMF-fixdate>"
BR_DIGITS   equ 64      ; "400"
BR_BLOCK    equ 72      ; the block: a size update (3), :status (1), date (1 + 1 + 29) at most
BR_FRAME    equ 176     ; one push + 176: aligned; the block's room is 104 octets

align 16
h2_bad_request:
    push    r13
    sub     rsp, BR_FRAME
    mov     r13, rdi
    mov     dword [rsp + BR_DIGITS], '400'
    lea     rax, [rel s_status]
    mov     [rsp + BR_STATUS + httpasm_field.name], rax
    lea     rax, [rsp + BR_DIGITS]
    mov     [rsp + BR_STATUS + httpasm_field.value], rax
    mov     dword [rsp + BR_STATUS + httpasm_field.name_length], 7
    mov     dword [rsp + BR_STATUS + httpasm_field.value_length], 3
    mov     dword [rsp + BR_STATUS + httpasm_field.id], 0
    mov     dword [rsp + BR_STATUS + httpasm_field.reserved], 0
    lea     rax, [rel s_date]
    mov     [rsp + BR_DATE + httpasm_field.name], rax
    mov     rax, [rbx + conn.worker]
    lea     rax, [rax + worker.date]        ; refreshed every second by the worker's loop
    mov     [rsp + BR_DATE + httpasm_field.value], rax
    mov     dword [rsp + BR_DATE + httpasm_field.name_length], 4
    mov     dword [rsp + BR_DATE + httpasm_field.value_length], 29
    mov     dword [rsp + BR_DATE + httpasm_field.id], 0
    mov     dword [rsp + BR_DATE + httpasm_field.reserved], 0
    mov     edi, BR_FRAME - BR_BLOCK
    xor     esi, esi
    call    h2_answer_room                  ; before the encoder's table moves
    test    eax, eax
    jnz     .reset
    mov     rdi, [r12 + h2.encoder]
    lea     rsi, [rsp + BR_STATUS]
    mov     edx, 2
    lea     rcx, [rsp + BR_BLOCK]
    mov     r8d, BR_FRAME - BR_BLOCK
    call    httpasm_hpack_encode
    test    rax, rax
    jle     .reset                          ; cannot happen in this room; the reset must come anyway
    mov     edi, H2_HEADERS
    mov     esi, H2_FLAG_END_HEADERS        ; no END_STREAM: the reset is the stream's last frame
    mov     edx, [r13 + h2stream.id]
    lea     rcx, [rsp + BR_BLOCK]
    mov     r8, rax
    call    h2_frame_sure
.reset:
    mov     edi, [r13 + h2stream.id]        ; closes the stream as reset by this side; the
    mov     esi, H2_PROTOCOL_ERROR          ; peer's doing, so a glitch and a reset counted
    call    h2_peer_stream_error
    add     rsp, BR_FRAME
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_h2_respond: a final response on a stream: HEADERS (and CONTINUATIONs when the block is
; larger than the peer's frame size), then the body as DATA frames as far as the windows allow;
; the rest waits on the stream (a copy) for WINDOW_UPDATE or a SETTINGS change.
;   The fields are checked with HTTP/1.1's response rules plus Upgrade (the core's
;   ha_check_fields): one set of rules for every version. Names go out lower-cased (RFC
;   9113 8.2), their flags kept (a NEVER_INDEXED field goes as HPACK's never-indexed literal,
;   RFC 7541 6.2.3). The library adds :status, date (unless given), content-length (except for
;   1xx, 204 and 304) and (M4 step 7d) on an HTTPS connection's first final answer the server's
;   HTTP/3 advertisement, alt-svc (server.alt_svc: RFC 7838 3, RFC 9114 3.1.1), unless the caller
;   gives its own - theirs stands, as in HTTP/1.1's writer (a "clear" must not meet an alternative
;   in one list), and counts as the connection's. h2c, an http origin's, gets none. HEAD and the
;   bodiless statuses end the stream on HEADERS.
;   An answer goes whole or not at all: all the memory it needs - room in the output for its
;   frames, a block for the content that must wait for window - is there before the encoder's table
;   moves and before a frame is written, and nothing behind that can fail. (Until 2026-12-26 a
;   HEADERS that found no room had moved the table already, so the client read the connection's later
;   answers with fields of others; and a content that found none left its HEADERS behind, to be
;   followed by those of the handler's next answer.)
;   Lent content (loan.asm) stays where it is, and needs neither: the flush sends it from there, behind the HEADERS (h2_loans_wait).
;   (2027-01-02) Of an answer in parts this writes the HEADERS alone (R_IN_PARTS for a loan), which then end the stream only where no content may follow them; and the trailers behind its content (R_TRAILERS for a status):
;   the caller's fields in HEADERS of their own, which end it.
;   In: rdi = conn, rsi = stream, edx = status (200-599), rcx = fields, r8d = count, r9 = body,
;   [rsp + 8] = the body's length, [rsp + 16] = its loan, or 0: the body is copied before this returns. Out: eax = 0, and the loan is this function's
;   (also when the stream is gone: the answer is
;   dropped), -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) (nothing sent; STATUS's also for
;   a 205 with a body, which must carry none), or -ENOMEM (nothing sent, the stream as it was) -
;   apart from it, as httpasm_exchange_respond answers the application.
;   Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
R_STATUS    equ 0
R_COUNT     equ 4
R_FIELDS    equ 8
R_BODY      equ 16
R_LENGTH    equ 24
R_LIST      equ 32      ; the field list (in the worker's h2_out)
R_ITEMS     equ 40      ; its records
R_NOBODY    equ 44      ; 1: the stream ends with the HEADERS
R_DIGITS    equ 48      ; ":status" and content-length's digits (24 octets)
R_BOUND     equ 72      ; the most octets its field block can have
R_REST      equ 80      ; h2_send_out's rsi: 1, or the block for the content that waits for window
R_FRAME     equ 88      ; six pushes + 88: aligned
R_LOAN      equ R_FRAME + 6 * 8 + 16    ; the caller's 8th argument, past the pushes and the return address
R_IN_PARTS  equ 1       ; no loan's address: the content comes in parts, behind this (ha_h2_part). .R_LENGTH is what the program says of all of it, or HTTPASM_LENGTH_UNKNOWN
R_TRAILERS  equ -1      ; no status: the fields are an answer's trailers, which the program's thread has checked

global ha_h2_respond:function hidden (ha_h2_respond.end - ha_h2_respond)
align 16
ha_h2_respond:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, R_FRAME
    mov     rbx, rdi
    mov     r13, rsi
    mov     [rsp + R_STATUS], edx
    mov     [rsp + R_FIELDS], rcx
    mov     [rsp + R_COUNT], r8d
    mov     [rsp + R_BODY], r9
    mov     rax, [rsp + R_FRAME + 6 * 8 + 8]
    mov     [rsp + R_LENGTH], rax
    mov     r12, [rbx + conn.h2]
    test    dword [r13 + h2stream.flags], HSF_CANCELLED
    jnz     .dropped                        ; the stream is gone: the answer is dropped
    test    r12, r12
    jz      .dropped
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    cmp     dword [rsp + R_STATUS], 200
    jb      .out
    cmp     dword [rsp + R_STATUS], 599
    ja      .no_status
    cmp     dword [rsp + R_STATUS], 205
    jne     .status_allowed
    cmp     qword [rsp + R_LENGTH], 0       ; 205 carries no content (RFC9110-15.3.6-3): refused
    jne     .out                            ; with a body, as HTTP/1.1's writer refuses it
.status_allowed:
    mov     rdi, [rsp + R_FIELDS]
    mov     esi, [rsp + R_COUNT]
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jz      .fields_ok
    add     eax, HTTPASM_ERROR_RULE         ; the rule's code, -(HTTPASM_ERROR_RULE + rule)
    neg     eax
    jmp     .out
.no_status:
    cmp     dword [rsp + R_STATUS], R_TRAILERS
    jne     .out
.fields_ok:
    mov     r15d, ecx                       ; bit 0: the caller gave a Date
    lea     r15d, [r15 + rdx * 2]           ; (M4 step 7d) bit 1: an Alt-Svc of its own

    ; Room in the worker's h2_out: the list (count + 4 records: (M4 step 7d) alt-svc the fourth of
    ; the library's), lower-cased names, the block.
    mov     eax, [rsp + R_COUNT]
    add     eax, 4
    shl     rax, 5
    mov     r14, rax                        ; the list's octets
    mov     rdi, [rsp + R_FIELDS]
    mov     esi, [rsp + R_COUNT]
    call    httpasm_hpack_encode_bound
    ; The block's bound with the four added fields (each 18 + its strings: :status 7 + 3,
    ; date 4 + 29, content-length 14 + 20, (7d) alt-svc 7 + ALT_SVC_ROOM's 32 = 202), rounded up.
    lea     rbp, [rax + 224]
    mov     [rsp + R_BOUND], rbp
    mov     ecx, [rsp + R_COUNT]
    mov     rdx, [rsp + R_FIELDS]
.name_room:
    test    ecx, ecx
    jz      .room_known
    mov     eax, [rdx + httpasm_field.name_length]
    add     rbp, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .name_room
.room_known:
    lea     rsi, [rbp + r14]                ; list + names + block (names counted in rbp too)
    mov     rdi, [rbx + conn.worker]
    cmp     rsi, [rdi + worker.h2_out_cap]
    jbe     .out_ready
    mov     [rdi + worker.h2_out_cap], rsi
    mov     rdi, [rdi + worker.h2_out]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_out
    mov     rdi, [rbx + conn.worker]
    mov     [rdi + worker.h2_out], rax
.out_ready:
    mov     rdi, [rbx + conn.worker]
    mov     rax, [rdi + worker.h2_out]
    mov     [rsp + R_LIST], rax
    lea     rbp, [rax + r14]                ; lower-cased names, then the block, go here
    mov     dword [rsp + R_ITEMS], 0
    mov     dword [rsp + R_NOBODY], 0
    cmp     dword [rsp + R_STATUS], R_TRAILERS
    je      .bodiless                       ; the caller's fields and no others, and the stream ends with them

    ; :status, three digits.
    mov     eax, [rsp + R_STATUS]
    xor     edx, edx
    mov     ecx, 100
    div     ecx
    add     al, '0'
    mov     [rsp + R_DIGITS], al
    mov     eax, edx
    xor     edx, edx
    mov     ecx, 10
    div     ecx
    add     al, '0'
    mov     [rsp + R_DIGITS + 1], al
    add     dl, '0'
    mov     [rsp + R_DIGITS + 2], dl
    lea     rsi, [rel s_status]
    mov     ecx, 7
    lea     rdx, [rsp + R_DIGITS]
    mov     r8d, 3
    xor     r9d, r9d                        ; the library's own fields carry no flags
    call    .item
    ; date, the worker's (unless the caller gave one).
    test    r15d, 1
    jnz     .dated
    lea     rsi, [rel s_date]
    mov     ecx, 4
    mov     rdx, [rbx + conn.worker]
    lea     rdx, [rdx + worker.date]
    mov     r8d, 29
    xor     r9d, r9d
    call    .item
.dated:
    ; (M4 step 7d) alt-svc: the server's HTTP/3 advertisement (written at its start: 0 octets when it
    ; makes none), on an HTTPS connection alone - h2c is an http origin's -, on its first final answer:
    ; a client caches it for the origin (ma), and every answer carrying it measured 0.04-0.06 us more
    ; each (HPACK's dynamic table, searched for it with repe cmpsb: docs/DESIGN.md, 7d), so the answers
    ; after the first go without it (H2F_ADVERTISED, this worker's alone). A caller's own (bit 1) stands
    ; in its place, and counts as the connection's.
    test    dword [r12 + h2.flags], H2F_ADVERTISED
    jnz     .advertised
    test    r15d, 2
    jnz     .callers_own
    cmp     qword [rbx + conn.tls], 0
    je      .advertised
    cmp     dword [rbx + conn.advertised], 0
    jne     .advertised                     ; the name that its client asked for has no HTTP/3 (tls_choose; nobody else writes it over HTTP/2)
    mov     rdx, [rbx + conn.worker]
    mov     rdx, [rdx + worker.server]
    mov     r8d, [rdx + server.alt_svc_length]
    test    r8d, r8d
    jz      .advertised
    lea     rdx, [rdx + server.alt_svc]
    lea     rsi, [rel s_alt_svc]
    mov     ecx, 7
    xor     r9d, r9d
    call    .item
.callers_own:
    ; (Marked when the item goes in: an answer that fails after this - no memory for its block - leaves its
    ; connection without the advertisement until its client's next connection, which offers it again.)
    or      dword [r12 + h2.flags], H2F_ADVERTISED
.advertised:
    ; Bodiless statuses, and HEAD (which keeps content-length: what GET would send).
    mov     eax, [rsp + R_STATUS]
    cmp     eax, 204
    je      .bodiless
    cmp     eax, 304
    je      .bodiless
    cmp     word [r13 + h2stream.request + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    jne     .length
    mov     dword [rsp + R_NOBODY], 1
.length:
    ; content-length: the body's decimal digits, or nothing where a HEAD's GET is not known.
    mov     rax, [rsp + R_LENGTH]
    cmp     rax, HTTPASM_LENGTH_UNKNOWN
    je      .caller_fields
    lea     rdi, [rsp + R_DIGITS + 24]      ; written backwards
    mov     ecx, 10
.digit:
    xor     edx, edx
    div     rcx
    add     dl, '0'
    dec     rdi
    mov     [rdi], dl
    test    rax, rax
    jnz     .digit
    lea     r8, [rsp + R_DIGITS + 24]
    sub     r8, rdi
    mov     rdx, rdi
    lea     rsi, [rel s_content_length]
    mov     ecx, 14
    xor     r9d, r9d
    call    .item
    jmp     .caller_fields
.bodiless:
    mov     dword [rsp + R_NOBODY], 1
.caller_fields:
    ; The caller's fields, names lower-cased (they were checked to be tokens).
    mov     r14d, [rsp + R_COUNT]
    mov     r15, [rsp + R_FIELDS]
.caller_field:
    test    r14d, r14d
    jz      .encode
    mov     rsi, [r15 + httpasm_field.name]
    mov     ecx, [r15 + httpasm_field.name_length]
    mov     rdi, rbp                        ; the lower-cased copy
    push    rcx
    push    rdi
.lower:
    test    ecx, ecx
    jz      .lowered
    movzx   eax, byte [rsi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .as_is
    or      eax, 0x20
.as_is:
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jmp     .lower
.lowered:
    pop     rsi                             ; the copy
    pop     rcx                             ; its length
    add     rbp, rcx
    mov     rdx, [r15 + httpasm_field.value]
    mov     r8d, [r15 + httpasm_field.value_length]
    movzx   r9d, word [r15 + httpasm_field.flags]   ; the caller's flags: NEVER_INDEXED and NO_INDEX reach the encoder
    call    .item
    add     r15, httpasm_field_size
    dec     r14d
    jmp     .caller_field

.encode:
    ; All the memory of the answer: room for its block and for what of its content goes now, and a block
    ; of its own for the rest, which waits for window.
    xor     r14d, r14d                      ; what waits
    xor     esi, esi                        ; what goes now
    mov     qword [rsp + R_REST], 1         ; no block: the windows hold back nothing yet
    cmp     dword [rsp + R_NOBODY], 0
    jne     .room
    mov     r14, [rsp + R_LENGTH]
    mov     rax, r14
    mov     rdi, r13
    call    h2_goes_now
    sub     r14, rsi
    cmp     qword [rsp + R_LOAN], 0
    je      .room
    xor     r14d, r14d                      ; lent: it goes from where it lies, and waits there
    xor     esi, esi
.room:
    mov     rdi, [rsp + R_BOUND]
    call    h2_answer_room
    test    eax, eax
    jnz     .no_memory
    test    r14, r14
    jz      .sure
    mov     rdi, r14
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + R_REST], rax
.sure:
    ; The HPACK block, after the names.
    mov     rdi, [r12 + h2.encoder]
    mov     rsi, [rsp + R_LIST]
    mov     edx, [rsp + R_ITEMS]
    mov     rcx, rbp
    mov     rax, [rbx + conn.worker]
    mov     r8, [rax + worker.h2_out]
    add     r8, [rax + worker.h2_out_cap]
    sub     r8, rbp                         ; the room left for it: the bound at least
    call    httpasm_hpack_encode            ; (never 0, which a room below the bound gets)
    mov     r14, rax                        ; the block's length
    ; END_STREAM on the HEADERS when nothing follows.
    xor     r15d, r15d
    cmp     dword [rsp + R_NOBODY], 0
    jne     .ends_here
    cmp     qword [rsp + R_LENGTH], 0
    jne     .frames
    cmp     qword [rsp + R_LOAN], R_IN_PARTS
    je      .frames                         ; (of no octets, and its program says later that it has ended, perhaps with trailers)
.ends_here:
    mov     r15d, H2_FLAG_END_STREAM
.frames:
    ; HEADERS, then CONTINUATIONs, each at most the peer's frame size.
    mov     ecx, [r12 + h2.peer_frame]
    mov     r8, r14
    cmp     r8, rcx
    cmova   r8, rcx                         ; this frame's fragment
    mov     esi, r15d
    cmp     r8, r14
    jne     .first_fragment
    or      esi, H2_FLAG_END_HEADERS
.first_fragment:
    push    r8
    sub     rsp, 8
    mov     edi, H2_HEADERS
    mov     edx, [r13 + h2stream.id]
    mov     rcx, rbp
    call    h2_frame_sure
    add     rsp, 8
    pop     r8
    add     rbp, r8
    sub     r14, r8
.continuation:
    test    r14, r14
    jz      .headers_sent
    mov     ecx, [r12 + h2.peer_frame]
    mov     r8, r14
    cmp     r8, rcx
    cmova   r8, rcx
    xor     esi, esi
    cmp     r8, r14
    jne     .middle
    mov     esi, H2_FLAG_END_HEADERS
.middle:
    push    r8
    sub     rsp, 8
    mov     edi, H2_CONTINUATION
    mov     edx, [r13 + h2stream.id]
    mov     rcx, rbp
    call    h2_frame_sure
    add     rsp, 8
    pop     r8
    add     rbp, r8
    sub     r14, r8
    jmp     .continuation
.headers_sent:
    or      dword [r13 + h2stream.flags], HSF_HEADERS_SENT | HSF_ANSWERED
    test    r15d, r15d
    jz      .body
    or      dword [r13 + h2stream.flags], HSF_END_SENT
    mov     rdi, r13
    call    h2_stream_done
    xor     eax, eax
    jmp     .out
.body:
    mov     rax, [rsp + R_LOAN]
    test    rax, rax
    jnz     .lent
    ; As much as the windows allow from the caller's body itself; a copy of the rest waits.
    mov     rax, [rsp + R_BODY]
    mov     [r13 + h2stream.out], rax
    mov     rax, [rsp + R_LENGTH]
    mov     [r13 + h2stream.out_length], rax
    mov     qword [r13 + h2stream.out_sent], 0
    mov     rdi, r13
    mov     rsi, [rsp + R_REST]             ; borrowed: not this stream's to free
    call    h2_send_out                     ; (eax: 0)
    jmp     .out
.lent:
    cmp     rax, R_IN_PARTS
    je      .went
    mov     [r13 + h2stream.loan], rax
    mov     rdi, r13
    xor     eax, eax                        ; (nothing of it went)
    call    h2_answer_waits
    mov     rdi, r13
    call    h2_loans_wait
.went:
    xor     eax, eax
    jmp     .out
.dropped:
    mov     rdi, [rsp + R_LOAN]             ; (taken all the same: nobody will read what was lent)
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    xor     eax, eax
    jmp     .out
.no_out:
    mov     rdi, [rbx + conn.worker]
    mov     qword [rdi + worker.h2_out_cap], 0
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, R_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .item: one more record in the list: rsi = name, ecx = its length, rdx = value, r8d = its
; length, r9w = its flags (a local routine of ha_h2_respond: rsp is 8 below its frame). The
; flags are the caller's own (0 for the library's fields): HPACK's encoder writes a
; NEVER_INDEXED field as a never-indexed literal (RFC 7541 6.2.3) and keeps a NO_INDEX one out
; of the table. (Until M4 step 7c's mutation testing found it, a dword of 0 went over the id
; and the flags together, and every caller's NEVER_INDEXED was dropped - HTTP/3's twin,
; h3_answer's .item, kept them.) Clobbers rax, rdi.
.item:
    mov     eax, [rsp + 8 + R_ITEMS]
    mov     rdi, rax
    shl     rdi, 5
    add     rdi, [rsp + 8 + R_LIST]
    mov     [rdi + httpasm_field.name], rsi
    mov     [rdi + httpasm_field.value], rdx
    mov     [rdi + httpasm_field.name_length], ecx
    mov     [rdi + httpasm_field.value_length], r8d
    mov     word [rdi + httpasm_field.id], 0
    mov     [rdi + httpasm_field.flags], r9w
    mov     dword [rdi + httpasm_field.reserved], 0
    inc     dword [rsp + 8 + R_ITEMS]
    ret
.end:

; -----------------------------------------------------------------------------
; h2_send_out: a stream's waiting body as DATA frames, as far as both send windows allow, each
; at most the peer's frame size; END_STREAM on the last. What a borrowed body (the caller's)
; still has to send is copied, so the caller may free its own. It cannot fail: the caller made
; room for the octets that go (h2_goes_now, h2_answer_room).
;   In: rbx = conn, r12 = h2, rdi = stream (with .out set), rsi = 0 when .out is the stream's own
;   copy; else .out is borrowed, and rsi is a heap block of as many octets as the windows hold
;   back, which becomes the stream's own - or 1 where they hold back none.
;   Out: eax = 0. The stream may be closed then, and freed unless a handler holds it. Clobbers every
;   caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_send_out:
    push    r13
    push    r14
    push    r15
    mov     r13, rdi
    mov     r15, rsi
.frame:
    mov     r14, [r13 + h2stream.out_length]
    sub     r14, [r13 + h2stream.out_sent]  ; left to send
    jz      .ended
    mov     rax, [r12 + h2.send_window]
    cmp     rax, [r13 + h2stream.send_window]
    cmovg   rax, [r13 + h2stream.send_window]
    test    rax, rax
    jle     .waiting                        ; no window: WINDOW_UPDATE or SETTINGS resumes it
    cmp     r14, rax
    cmova   r14, rax
    mov     eax, [r12 + h2.peer_frame]
    cmp     r14, rax
    cmova   r14, rax                        ; this frame's octets
    xor     esi, esi
    mov     rax, [r13 + h2stream.out_length]
    sub     rax, [r13 + h2stream.out_sent]
    cmp     r14, rax
    jne     .not_last
    mov     esi, H2_FLAG_END_STREAM
.not_last:
    mov     edi, H2_DATA
    mov     edx, [r13 + h2stream.id]
    mov     rcx, [r13 + h2stream.out]
    add     rcx, [r13 + h2stream.out_sent]
    mov     r8, r14
    call    h2_frame_sure
    sub     [r12 + h2.send_window], r14
    sub     [r13 + h2stream.send_window], r14
    add     [r13 + h2stream.out_sent], r14
    add     [r13 + h2stream.moved], r14     ; the answer moves: what its client is judged by once its window is shut (ha_h2_expire),
    add     [r12 + h2.window_taken], r14    ; and what it is where the connection's is
    jmp     .frame
.ended:
    test    r15, r15
    jnz     .borrowed_done
    mov     rdi, [r13 + h2stream.out]
    call    free wrt ..plt
.borrowed_done:
    mov     qword [r13 + h2stream.out], 0
    or      dword [r13 + h2stream.flags], HSF_END_SENT
    mov     rdi, r13
    call    h2_stream_done
    xor     eax, eax
    jmp     .out
.waiting:
    test    r15, r15
    jz      .waits_on
    ; The answer begins to wait here. The caller's body: what is left goes into the block made for it (ha_h2_respond).
    mov     rdi, r13
    mov     rax, [r13 + h2stream.out_sent]
    call    h2_answer_waits
    mov     rdi, r15
    mov     rsi, [r13 + h2stream.out]
    add     rsi, [r13 + h2stream.out_sent]
    mov     rcx, r14
    mov     [r13 + h2stream.out], r15
    rep     movsb
    mov     [r13 + h2stream.out_length], r14
    mov     qword [r13 + h2stream.out_sent], 0
.waits_on:
    ; Held back by its own window, whatever the connection's: its own WINDOW_UPDATE or a SETTINGS change lets it go on, and nothing else has to look at it. Or by the connection's alone:
    ; then it is among those that a WINDOW_UPDATE on stream 0 is for, and stays where it was there if it has had its turn already (h2_resume_held).
    mov     rdi, r13
    cmp     qword [r13 + h2stream.send_window], 0
    jle     .own_window
    lea     rax, [r12 + h2.held]
    call    h2_waits
    jmp     .kept
.own_window:
    call    h2_waits_no_more
.kept:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    ret

; =============================================================================
; Lent content (loan.asm) on HTTP/2. Nothing of it waits in the output: a stream that has some and may send it says so (h2_loans_wait, C_H2_LOANS), and
; the connection's flush, which is where the socket is asked to take octets, makes DATA frames of it where it lies (h2_loans_planned). In the clear the kernel takes
; them, their heads and their content by turns in one sendmsg (ha_h2_loans_send); over TLS the seal does, each record as many whole frames as it has room for
; (ha_h2_loans_record).
;   So a window of many MiB costs no copy and no memory, however slowly its client reads, and a frame is made no sooner than the socket can have it: a
; small answer that comes in the middle of a large one waits for what the socket has already, and for nothing else.
;   (Until it was measured on 2026-12-30 it went into the output as copied content does, 64 KiB at a time. With 18 sends for a MiB instead of one or two that cost
; 1.28 to 1.38 times what copying at once does.)
; =============================================================================

; -----------------------------------------------------------------------------
; h2_loans_wait: a stream's lent content may be able to go on: it waits for its turn (h2.lent), and where the connection's window lets anything go the next flush
; looks there. A stream whose own window is shut does not wait: its WINDOW_UPDATE or a SETTINGS brings it here again (h2_send_data). Nothing of this once the connection's
; last GOAWAY is written, behind which no answer goes on.
;   Both looks at a window save work alone: the next plan would take a stream that is shut out of the list, and find nobody where the connection's is spent.
;   In: rbx = conn, r12 = h2, rdi = stream (.loan set, and some of it left). Clobbers rax, rcx and the flags.
; h2_loans_go: the connection's next flush looks for lent content, if its window lets anything go. In: rbx = conn, r12 = h2. Clobbers the flags alone.
; -----------------------------------------------------------------------------
align 16
h2_loans_wait:
    test    dword [r12 + h2.flags], H2F_CLOSING
    jnz     h2_loans_go.out
    cmp     qword [rdi + h2stream.send_window], 0
    jle     h2_loans_go.out
    lea     rax, [r12 + h2.lent]
    call    h2_waits
h2_loans_go:
    cmp     qword [r12 + h2.send_window], 0
    jle     .out                            ; (h2_resume_held comes here once it opens)
    or      dword [rbx + conn.flags], C_H2_LOANS
.out:
    ret

; -----------------------------------------------------------------------------
; h2_loan_next: the next frame of lent content that the windows let go. The streams that have some take turns, so that a large answer does not hold up the others: the first one leaves the
; list, and who makes the frame puts it behind the others again if more of it may go (h2_loan_goes).
;   Of an answer in parts a frame has octets of one part alone, so many small ones are many small frames. They go together all the same: with one message, or in one record.
;   In: rbx = conn, r12 = h2, rdx = the most octets of content that the frame may have. Out: rdi = the stream, or 0: none may send now; rsi = the octets of its content. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
h2_loan_next:
    cmp     qword [r12 + h2.send_window], 0
    jle     .none
    mov     rdi, [r12 + h2.lent + h2links.next]
    lea     rax, [r12 + h2.lent]
    cmp     rdi, rax
    je      .none
    call    h2_waits_no_more
    H2_GOING rax, rdi
    mov     rax, [rax + loan.left]
    call    h2_goes_now
    cmp     rsi, rdx
    cmova   rsi, rdx
    test    rsi, rsi
    jz      h2_loan_next                    ; a SETTINGS has shut its own window since it came here: it waits for that now, and nobody meets it here again
    ret
.none:
    xor     edi, edi
    ret

; -----------------------------------------------------------------------------
; h2_loan_goes: so many octets of a stream's lent content go: out of what is left of it, and out of both windows. Where more of it may go, it waits behind the others.
; (The answer moves, which is what the stream is judged by, as in h2_send_out.)
;   Behind a part of an answer the next one that waits is at its turn. (The loan itself stays at the stream until its frames are on their way: h2_frames_gone.)
;   In: rbx = conn, r12 = h2, rdi = stream (.loan set, in no list), rsi = the octets. Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_loan_goes:
    H2_GOING rax, rdi
    add     [rax + loan.body], rsi
    sub     [r12 + h2.send_window], rsi
    add     [r12 + h2.window_taken], rsi
    add     [rdi + h2stream.moved], rsi
    sub     [rdi + h2stream.send_window], rsi
    sub     [rax + loan.left], rsi
    jnz     .more
    mov     rax, [rax + loan.chain]
    test    dword [rdi + h2stream.flags], HSF_PARTS
    jz      .out                            ; all of it
    mov     rcx, [rdi + h2stream.exchange + exchange.flow]
    mov     [rcx + xflow.first], rax
    test    rax, rax
    jz      .out
.more:
    cmp     qword [rdi + h2stream.send_window], 0
    jle     .out                            ; its own window holds the rest back: h2_loans_wait says why it is in no list
    lea     rax, [r12 + h2.lent]
    jmp     h2_waits                        ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; h2_loan_back: so many octets of a stream's lent content have not gone after all: they are left of it again, and of both windows, and it is the first one's turn.
;   In: rbx = conn, r12 = h2, rdi = stream (.loan set), rsi = the octets, rdx = the loan that they are of. Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
h2_loan_back:
    sub     [rdx + loan.body], rsi
    add     [rdx + loan.left], rsi
    test    dword [rdi + h2stream.flags], HSF_PARTS
    jz      .whole
    mov     rax, [rdi + h2stream.exchange + exchange.flow]
    mov     [rax + xflow.first], rdx        ; the next frame is made of this one again
.whole:
    add     [r12 + h2.send_window], rsi
    sub     [r12 + h2.window_taken], rsi
    add     [rdi + h2stream.send_window], rsi
    sub     [rdi + h2stream.moved], rsi
    call    h2_waits_no_more                ; (it may wait behind the others for what it had beyond this)
    mov     rax, [r12 + h2.lent + h2links.next]
    jmp     h2_waits                        ; (a tail call) at the end of a list that begins with whoever is first now: in front of that one

; -----------------------------------------------------------------------------
; h2_loan_ends: the last frame of a stream's lent content is on its way: nothing reads it there any more, and the stream has ended on this side. Where it was the
; last one of a client that is leaving, the connection ends as well: ha_h2_process sees that only when frames come, and none may come any more.
;   In: rbx = conn, r12 = h2, rdi = stream, which may be freed by this (h2_stream_done). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_loan_ends:
    push    r13                             ; (aligned for the calls)
    mov     r13, rdi
    mov     rdi, [r13 + h2stream.loan]
    mov     qword [r13 + h2stream.loan], 0
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    or      dword [r13 + h2stream.flags], HSF_END_SENT
    mov     rdi, r13
    call    h2_stream_done
    pop     r13                             ; (on into h2_last_gone)

; -----------------------------------------------------------------------------
; h2_last_gone: a stream has ended within a flush. Of a client that is leaving (its GOAWAY came) the last one ends the connection.
;   In: rbx = conn, r12 = h2; rsp as a function is entered with. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
h2_last_gone:
    test    dword [r12 + h2.flags], H2F_GOAWAY_RECEIVED
    jz      .out
    cmp     dword [r12 + h2.stream_count], 0
    jne     .out
    mov     edi, H2_NO_ERROR
    jmp     h2_connection_error             ; (a tail call) its GOAWAY goes behind that frame, and then the connection closes
.out:
    ret

; -----------------------------------------------------------------------------
; h2_loans_planned: the next DATA frames of lent content for one message, or for one record: as many as it has room for, each with H2_MIN_FRAME_SIZE (2^14) octets of
;   content at the most, a stream's behind another's. They count as gone from here on; those that have not after all are given back (h2_loans_back).
;   In: rbx = conn (C_H2_LOANS), r12 = h2, r14 = the worker's struc gather, rbp = the room, heads included: 10 octets at the least. Out: r15d = how many frames, which
;   gather.frames, .heads, .streams and .loans have; 0: none may go now. rbp = the room that is left. C_H2_LOANS is off where every content goes as far as its windows let it, on where one may have
;   more than there was room for. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_loans_planned:
    and     dword [rbx + conn.flags], ~C_H2_LOANS
    xor     r15d, r15d
.frame:
    lea     rdx, [rbp - H2_FRAME_HEADER]
    mov     eax, H2_MIN_FRAME_SIZE
    cmp     rdx, rax
    cmova   rdx, rax
    call    h2_loan_next                    ; rdi = the stream, rsi = the frame's content
    test    rdi, rdi
    jz      .planned
    mov     [r14 + gather.streams + r15 * 8], rdi
    mov     rax, r15
    shl     rax, 5
    lea     r9, [r14 + gather.frames + rax] ; its two parts
    shr     rax, 1
    lea     r10, [r14 + gather.heads + rax] ; its head
    mov     [r9], r10
    mov     qword [r9 + 8], H2_FRAME_HEADER
    H2_GOING rax, rdi
    mov     [r14 + gather.loans + r15 * 8], rax
    mov     rcx, [rax + loan.body]
    mov     [r9 + 16], rcx
    mov     [r9 + 24], rsi
    sub     rbp, rsi
    sub     rbp, H2_FRAME_HEADER
    xor     ecx, ecx
    mov     edx, [rax + loan.ends]          ; (END_STREAM where the answer ends with it)
    cmp     rsi, [rax + loan.left]
    cmove   ecx, edx
    push    rcx
    call    h2_loan_goes
    pop     rcx
    mov     edx, H2_DATA
    mov     r8d, [rdi + h2stream.id]
    mov     rdi, r10
    call    h2_frame_header
    inc     r15d
    cmp     r15d, HA_GATHER_FRAMES
    jae     .more
    cmp     rbp, H2_FRAME_HEADER + HA_GATHER_LEAST
    jae     .frame                          ; (in the few octets that are left a frame would be more head than content)
.more:
    or      dword [rbx + conn.flags], C_H2_LOANS    ; whether there is any, the next plan says
.planned:
    ret

; -----------------------------------------------------------------------------
; h2_loans_back: the frames of a plan from one on have not gone after all: their content is where it was, and may go. The last one comes back first, and each in front of it: so their streams
; have their turns as the frames had.
;   In: rbx = conn, r12 = h2, r14 = the worker's struc gather, r13d = the first of them, r15d = the plan's frames (more than r13d). Clobbers r15 and every caller-saved register but r8.
; -----------------------------------------------------------------------------
align 16
h2_loans_back:
    or      dword [rbx + conn.flags], C_H2_LOANS
.frame:
    dec     r15d
    mov     rdi, [r14 + gather.streams + r15 * 8]
    mov     rdx, [r14 + gather.loans + r15 * 8]
    mov     rax, r15
    shl     rax, 5
    mov     rsi, [r14 + gather.frames + rax + 24]
    call    h2_loan_back
    cmp     r15d, r13d
    ja      .frame
    ret

; -----------------------------------------------------------------------------
; h2_frames_gone: the first so many frames of a plan are on their way: each that was its answer's last one ends it, and of an answer in parts each makes room for more. Only now, with every other frame of the
; plan settled, for this frees streams and writes frames.
;   In: rbx = conn, r12 = h2, r14 = the worker's struc gather, ebp = how many. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_frames_gone:
    push    r13                             ; (aligned for the calls)
    xor     r13d, r13d
.frame:
    cmp     r13d, ebp
    jae     .out
    mov     rdi, [r14 + gather.streams + r13 * 8]
    mov     rax, r13
    shl     rax, 4
    test    byte [r14 + gather.heads + rax + 4], H2_FLAG_END_STREAM     ; (a frame header's flags)
    jnz     .ends
    test    dword [rdi + h2stream.flags], HSF_PARTS
    jz      .next                           ; (more of a whole answer's content is left)
    mov     rsi, [r14 + gather.frames + rax * 2 + 24]
    mov     rdx, [r14 + gather.frames + rax * 2 + 16]
    add     rdx, rsi
    call    h2_part_leaves
    jmp     .next
.ends:
    call    h2_loan_ends
.next:
    inc     r13d
    jmp     .frame
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_part_leaves: some octets of an answer in parts are on their way, and its stream goes on: whoever waits for room may have it now. Were they a part's last ones, its loan is over; and behind the last part of an answer
; that has ended go its trailers.
;   In: rbx = conn, r12 = h2, rdi = stream (HSF_PARTS), rsi = the octets, rdx = where they ended. Clobbers every caller-saved register. The stream may be freed by this (h2_trailers).
; -----------------------------------------------------------------------------
align 16
h2_part_leaves:
    push    rbp
    push    r13
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r13, rdi
    mov     rbp, [r13 + h2stream.loan]      ; (the loan that they are of: those before it went when its first frame had not)
    mov     rcx, rsi
    xor     eax, eax
    cmp     [rbp + loan.left], rax
    cmovne  rbp, rax
    jne     .counted
    cmp     [rbp + loan.body], rdx
    cmovne  rbp, rax                        ; (all of it was planned, and a later frame has its end)
.counted:
    mov     rdi, [rbx + conn.worker]
    mov     rsi, [r13 + h2stream.exchange + exchange.flow]
    add     rcx, [rsi + xflow.left]
    call    ha_flow_left
    test    rbp, rbp
    jz      .out
    mov     rcx, [r13 + h2stream.exchange + exchange.flow]
    mov     rax, [rbp + loan.chain]
    mov     [r13 + h2stream.loan], rax
    test    rax, rax
    jnz     .over
    mov     [rcx + xflow.last], rax
    mov     rsi, [rcx + xflow.tail]
    test    rsi, rsi
    jz      .over
    mov     rdi, r13
    call    h2_trailers                     ; (they may lie in this loan's block, which is freed as the turn ends)
    call    h2_last_gone
.over:
    mov     rdi, rbp
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
.out:
    add     rsp, 8
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; h2_trailers: the fields behind an answer's content, in HEADERS of their own, which end the stream. Without memory for them the client hears that the answer is not whole: the stream is reset.
;   In: rbx = conn, r12 = h2, rdi = stream, rsi = the part that has them (struc xpart). Clobbers every caller-saved register. The stream may be freed by this.
; -----------------------------------------------------------------------------
align 16
h2_trailers:
    push    rdi
    sub     rsp, 16                         ; one push and two arguments: aligned for the call
    xor     r9d, r9d                        ; no content,
    mov     [rsp], r9
    mov     [rsp + 8], r9                   ; and no loan
    mov     rcx, [rsi + xpart.trailers]
    mov     r8d, [rsi + xpart.trailer_count]
    mov     edx, R_TRAILERS
    mov     rsi, rdi
    mov     rdi, rbx
    call    ha_h2_respond
    add     rsp, 16
    pop     rdi
    test    eax, eax
    jz      .out
    mov     edi, [rdi + h2stream.id]
    mov     esi, H2_INTERNAL_ERROR
    jmp     h2_stream_error                 ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; ha_h2_loans_send: (in the clear) lent content of a connection's streams goes to the socket from where it lies, behind what is left of the output: HA_GATHER_FRAMES
;   DATA frames at the most in one sendmsg, again and again until none may go any more or the socket is full. After
;   HA_LOAN_TURN octets the connection waits as if it were full (connection.asm's loan_flush has the same, and why).
;   A socket that is nearly full cuts a message anywhere. A frame that has begun has to go on, whatever becomes of its stream, so its rest is copied into the output, 16 KiB
;   at the most; those behind it are as if they had never been made. So a stream that is reset has nothing of it on the way that anybody would have to look for.
;   Under io_uring as well this is a system call of its own: the message lies with the worker, not with the connection, and is over with the call.
;   In: rbx = conn (C_H2_LOANS, no TLS; no SEND of its output is with io_uring). Out: eax = 0: nothing more of it may go now, and what the output holds is the caller's to
;   send; 1: the rest waits for the socket; 2: its share of the turn went, and the rest waits for the next one, whether the socket has room or not; negative: the send failed, or a
;   cut frame's rest found no memory: the connection has to close. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
LS_SHARE    equ 0       ; what its share of the turn has left, in octets
LS_FRAME    equ 16      ; five pushes + 16: aligned
LS_ROOM     equ HA_GATHER_FRAMES * (H2_FRAME_HEADER + H2_MIN_FRAME_SIZE)

global ha_h2_loans_send:function hidden (ha_h2_loans_send.end - ha_h2_loans_send)
align 16
ha_h2_loans_send:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, LS_FRAME
    mov     r14, [rbx + conn.worker]
    add     r14, worker.gather
    mov     r12, [rbx + conn.h2]            ; (never 0 here: a state that is folded has no stream, and takes C_H2_LOANS off)
    mov     qword [rsp + LS_SHARE], HA_LOAN_TURN
.message:
    mov     ebp, LS_ROOM
    call    h2_loans_planned
    test    r15d, r15d
    jz      .none
    mov     rcx, [rbx + conn.wsent]
    mov     rax, [rbx + conn.wbuf]          ; (without an output 0, and 0 octets of it)
    add     rax, rcx
    mov     [r14 + gather.parts], rax
    mov     rdx, [rbx + conn.wlen]
    sub     rdx, rcx
    mov     [r14 + gather.parts + 8], rdx
    sub     rdx, rbp
    lea     rbp, [rdx + LS_ROOM]            ; the message's octets
    lea     rax, [r14 + gather.parts]
    mov     [r14 + gather.message + MSGHDR_IOV], rax    ; (no address, no control data: the rest of it is 0 since the worker was made)
    lea     eax, [r15 + r15 + 1]
    mov     [r14 + gather.message + MSGHDR_IOVLEN], rax
.send:
    lea     rsi, [r14 + gather.message]
    mov     edi, [rbx + conn.fd]
    mov     edx, MSG_NOSIGNAL               ; a closed peer is an error code, not a SIGPIPE
    mov     eax, SYS_sendmsg
    syscall
    test    rax, rax
    js      .refused
    add     [rbx + conn.moved], rax         ; octets that left: an answer's progress
    sub     [rsp + LS_SHARE], rax
    cmp     rax, rbp
    jne     .full
    mov     rdi, rbx                        ; all of it went, the output first
    call    ha_output_give
    mov     ebp, r15d
    call    h2_frames_gone
    test    dword [rbx + conn.flags], C_H2_LOANS
    jz      .none
    cmp     qword [rsp + LS_SHARE], 0
    jg      .message
    mov     eax, 2
    jmp     .out
.waits:
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, LS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.refused:
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    jne     .out                            ; (eax: -errno)
    xor     eax, eax                        ; none of it
.full:
    ; The socket took rax octets, fewer than there are: the output's, then whole frames, then perhaps the beginning of one.
    xor     ebp, ebp                        ; the frames that have gone
    mov     rcx, [r14 + gather.parts + 8]
    cmp     rax, rcx
    jae     .output_went
    add     [rbx + conn.wsent], rax
    jmp     .settle
.output_went:
    sub     rax, rcx
    lea     rdx, [r14 + gather.frames]
.whole:
    mov     rcx, [rdx + 24]
    add     rcx, H2_FRAME_HEADER
    sub     rax, rcx
    jb      .last                           ; (at the last one at the latest: less went than all of them)
    add     rdx, 32
    inc     ebp
    jmp     .whole
.last:
    add     rax, rcx                        ; so much of this one went
    jnz     .cut
    mov     rdi, rbx
    call    ha_output_give
    jmp     .settle
.cut:
    mov     r13, rax
    mov     rsi, rcx
    sub     rsi, rax                        ; its rest
    xor     eax, eax
    mov     [rbx + conn.wlen], rax          ; (what the output held has gone)
    mov     [rbx + conn.wsent], rax
    mov     rdi, rbx
    call    ha_output_reserve
    test    eax, eax
    jnz     .no_rest
    mov     rax, rbp
    shl     rax, 5
    lea     rdx, [r14 + gather.frames + rax]
    mov     rdi, [rbx + conn.wbuf]
    mov     ecx, H2_FRAME_HEADER
    sub     rcx, r13
    jbe     .head_went
    mov     rsi, [rdx]                      ; not even all of its head went
    add     rsi, r13
    rep     movsb
    mov     r13d, H2_FRAME_HEADER
.head_went:
    mov     rsi, [rdx + 16]
    lea     rsi, [rsi + r13 - H2_FRAME_HEADER]
    mov     rcx, [rdx + 24]
    add     rcx, H2_FRAME_HEADER
    sub     rcx, r13                        ; what is left of its content
    rep     movsb
    sub     rdi, [rbx + conn.wbuf]
    mov     [rbx + conn.wlen], rdi
    inc     ebp                             ; it counts as gone
.settle:
    mov     r13d, ebp
    cmp     r13d, r15d
    jae     .gone                           ; (the last one was cut, and is in the output)
    call    h2_loans_back
.gone:
    call    h2_frames_gone
    jmp     .waits
.no_rest:
    ; (eax: -ENOMEM) That frame stays as it is, so nothing may go behind it: the client would read the goodbye of a connection that closes as its content.
    or      dword [r12 + h2.flags], H2F_CLOSING
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_h2_loans_ready: (over TLS) how much lent content may go now, all streams' together: for records of none no buffer is taken, and what is left of several answers fills a large
;   one. (By the next stream's alone the last frames of answers that go side by side each left in a send of their own: 1.75 of them for 64 KiB, not 1. Measured on 2026-12-30.)
;   That is all that the sum is for: a wrong one takes a buffer that is too large, or has more sends of what is there, and no client reads anything else.
;   In: rbx = conn (C_H2_LOANS), rdi = enough: with more than that, nobody counts on. Out: rax = the octets; 0: none may go, and C_H2_LOANS is off until a window opens. Clobbers
;   every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_loans_ready:function hidden (ha_h2_loans_ready.end - ha_h2_loans_ready)
align 16
ha_h2_loans_ready:
    mov     rdx, [rbx + conn.h2]            ; (there, as in ha_h2_loans_send)
    mov     r9, [rdx + h2.send_window]      ; (which they share)
    add     rdx, h2.lent                    ; the list, where its round ends
    xor     r8d, r8d
    test    r9, r9
    jle     .none
    mov     r10, rdi
    mov     rdi, [rdx + h2links.next]
.stream:
    ; Each that is counted sends with this flush: the sum ends where the record is full or the connection's window spent, so nobody is looked at again and again for nothing.
    cmp     rdi, rdx
    je      .counted
    mov     r11, [rdi + h2stream.waits + h2links.next]
    mov     rsi, [rdi + h2stream.send_window]
    test    rsi, rsi
    jle     .shut
    H2_GOING rax, rdi                       ; (of a chain the first part alone: it may be more)
    mov     rax, [rax + loan.left]
    cmp     rax, rsi
    cmova   rax, rsi
    add     r8, rax
    cmp     r8, r9
    jae     .all
    cmp     r8, r10
    ja      .counted
.next:
    mov     rdi, r11
    jmp     .stream
.shut:
    call    h2_waits_no_more                ; (as in h2_loan_next)
    jmp     .next
.all:
    mov     r8, r9
.counted:
    test    r8, r8
    jz      .none
    mov     rax, r8
    ret
.none:
    and     dword [rbx + conn.flags], ~C_H2_LOANS   ; (as the plan would that the fill behind this makes, h2_loans_planned: it finds nobody either)
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_loans_record: (over TLS) one record's plaintext: what is left of the output, and behind it as many DATA frames of lent content as there is room for, put together at the
;   place that the record has for it, where the seal finds it without a copy of its own (tls_fill). Its caller says whether it was sealed (ha_h2_loans_sealed): the engine may
;   have something to say before it, and then it is made anew.
;   In: rbx = conn (C_H2_LOANS), rdi = the place, rsi = the most octets that a record has there, 10 more than the output has left at the least, rdx = how many
;   fit there now (signed). Out: rax = the octets there; 0: they do not all fit, and what lies before them goes first (C_H2_LOANS), or no content
;   may go now, and the output goes by itself (C_H2_LOANS is off). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
LR_PLACE    equ 0
LR_MOST     equ 8       ; what a record has; then what this one has
LR_ROOM     equ 16
LR_FRAME    equ 32      ; five pushes + 32: aligned

global ha_h2_loans_record:function hidden (ha_h2_loans_record.end - ha_h2_loans_record)
align 16
ha_h2_loans_record:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, LR_FRAME
    mov     [rsp + LR_PLACE], rdi
    mov     [rsp + LR_MOST], rsi
    mov     [rsp + LR_ROOM], rdx
    mov     r12, [rbx + conn.h2]            ; (there, as in ha_h2_loans_send)
    mov     r14, [rbx + conn.worker]
    add     r14, worker.gather
    mov     rbp, rsi
    add     rbp, [rbx + conn.wsent]
    sub     rbp, [rbx + conn.wlen]          ; the room behind what is left of the output
    call    h2_loans_planned
    mov     [r14 + gather.count], r15d
    mov     rax, [rsp + LR_MOST]
    sub     rax, rbp                        ; the record's octets
    test    r15d, r15d
    jz      .none
    cmp     rax, [rsp + LR_ROOM]
    jg      .no_room
    mov     [rsp + LR_MOST], rax
    mov     rdi, [rsp + LR_PLACE]
    mov     rsi, [rbx + conn.wbuf]
    add     rsi, [rbx + conn.wsent]
    mov     rcx, [rbx + conn.wlen]
    sub     rcx, [rbx + conn.wsent]
    COPY_OCTETS
    lea     rdx, [r14 + gather.frames]
.frame:
    mov     rsi, [rdx]
    movdqu  xmm0, [rsi]                     ; the head: nine octets, and seven that its content goes over, or the seal
    movdqu  [rdi], xmm0
    add     rdi, H2_FRAME_HEADER
    mov     rsi, [rdx + 16]
    mov     rcx, [rdx + 24]
    rep     movsb
    add     rdx, 32
    dec     r15d
    jnz     .frame
    mov     rax, [rsp + LR_MOST]
.out:
    add     rsp, LR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.no_room:
    xor     r13d, r13d
    call    h2_loans_back
.none:
    xor     eax, eax
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_h2_loans_sealed: (over TLS) what became of the plaintext that ha_h2_loans_record made last. In a record, its content is the program's again as far as it goes, and with an
;   answer's last frame the answer is over; or it was not sealed, and is as if it had never been made.
;   In: rbx = conn, edi = 1 for a record, 0 for none. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_loans_sealed:function hidden (ha_h2_loans_sealed.end - ha_h2_loans_sealed)
align 16
ha_h2_loans_sealed:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     r12, [rbx + conn.h2]
    mov     r14, [rbx + conn.worker]
    add     r14, worker.gather
    mov     r15d, [r14 + gather.count]
    test    edi, edi
    jz      .back
    mov     ebp, r15d
    call    h2_frames_gone
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.back:
    xor     r13d, r13d
    call    h2_loans_back
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; h2_send_data: resumes a stream's waiting body (h2_send_out on its own copy). When the output has no memory to grow, the
;   answer cannot go on: the client hears so at once - the stream reset, INTERNAL_ERROR (RFC 9113 5.4.2) - and the copy goes with
;   the stream. (Until 2026-12-23 the copy was forgotten, never freed, and the client left to wait for the rest until the idle
;   timeout: tests/native/faults.c found it once it looked for leaks.)
;   Lent content goes on beside that of the other streams, with the connection's next flush.
;   In: rbx = conn, r12 = h2, rdi = stream. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_send_data:
    cmp     qword [rdi + h2stream.out], 0
    je      .none
    mov     rax, [rdi + h2stream.out_length]
    sub     rax, [rdi + h2stream.out_sent]
    call    h2_goes_now
    test    rsi, rsi
    jz      .send                           ; nothing can go: which window holds it is h2_send_out's to say
    push    rdi                             ; one push: aligned for the call
    xor     edi, edi                        ; no field block
    call    h2_answer_room
    pop     rdi
    test    eax, eax
    jnz     .failed
.send:
    xor     esi, esi
    jmp     h2_send_out                     ; (a tail call)
.none:
    cmp     qword [rdi + h2stream.loan], 0
    jne     h2_loans_wait                   ; (a tail call)
    ret
.failed:
    mov     edi, [rdi + h2stream.id]
    mov     esi, H2_INTERNAL_ERROR
    jmp     h2_stream_error                 ; (a tail call)

; -----------------------------------------------------------------------------
; h2_resume_held: the connection's window has opened: the streams that waited for it alone go on, the one that came first as far as it can, then the next; and lent content with the
; connection's flush.
;   Each of them sends something here or leaves the list: where its own window has been shut by a SETTINGS meanwhile (h2_send_out), where it ends, and where its next octets
; find no memory (h2_send_data: it is reset). So this ends, and costs what it sends.
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_resume_held:
    sub     rsp, 8
.stream:
    cmp     qword [r12 + h2.send_window], 0
    jle     .out                            ; spent: whoever is left is first the next time
    mov     rdi, [r12 + h2.held + h2links.next]
    lea     rax, [r12 + h2.held]
    cmp     rdi, rax
    je      .lent
    call    h2_send_data
    jmp     .stream
.lent:
    lea     rax, [r12 + h2.lent]
    cmp     [rax + h2links.next], rax
    je      .out
    call    h2_loans_go
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h2_resume: every active stream's own window has grown (a SETTINGS): those with a waiting body send what the windows now allow, and where the connection's is spent they wait for that
; from now on (h2.held). A stream
; that finishes leaves the active set (its slot taken by the last one), so the index advances
; only past streams that stay.
;   In: rbx = conn, r12 = h2. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_resume:
    push    r13
    push    r14
    sub     rsp, 8
    xor     r13d, r13d
.stream:
    cmp     r13d, [r12 + h2.stream_count]
    jae     .out
    mov     r14, [r12 + h2.streams_at]
    mov     r14, [r14 + r13 * 8]
    mov     rdi, r14
    call    h2_send_data
    cmp     r13d, [r12 + h2.stream_count]
    jae     .out
    mov     rax, [r12 + h2.streams_at]
    cmp     [rax + r13 * 8], r14
    jne     .stream                         ; it finished: another stream has this slot now
    inc     r13d
    jmp     .stream
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_stream_done: the response ended (END_STREAM sent). If the request ended too, the stream
; closes normally; if not (an early answer), it is reset with NO_ERROR so the client stops
; sending (RFC9113-8.1-3).
;   In: rbx = conn, r12 = h2, rdi = stream. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
h2_stream_done:
    sub     rsp, 8
    test    dword [rdi + h2stream.flags], HSF_END_RECEIVED
    jz      .early
    mov     esi, H2C_NORMAL
    call    h2_close
    jmp     .out
.early:
    mov     edi, [rdi + h2stream.id]
    mov     esi, H2_NO_ERROR
    call    h2_stream_error
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_h2_part: a part of a deferred stream's answer (httpasm_exchange_part, _abort), posted by another thread, on the worker: the HEADERS with the first one, then its content, and with the last one the stream's end.
;   A few octets that nothing holds up go into the output at once, behind what other streams have there, and leave with the turn's send. What has to wait, and whatever was lent, becomes the last loan of the stream's
; chain, which the flush sends from where it lies as it does a whole answer's (h2_loans_wait): copied content in the very block that the part came in, so it is not copied again. While the socket is full everything waits
; like that, for what lies in the output counts as gone, and a program that looks how much waits would never stop.
;   Without memory for what the stream needs now its answer cannot go on: the client hears so at once (RST_STREAM, INTERNAL_ERROR), and so does the program (ha_exchange_gone), if it has more of it.
;   In: rdi = conn, rsi = the part (struc completion, .part not 0), which is this function's. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PA_OCTETS   equ 0       ; the octets of its content
PA_BLOCK    equ 8       ; its block, which is freed here; 0: it lies in the exchange's flow, or something waits in it
PA_FRAME    equ 24      ; six pushes + 24: aligned for the calls
global ha_h2_part:function hidden (ha_h2_part.end - ha_h2_part)
align 16
ha_h2_part:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PA_FRAME
    mov     rbx, rdi
    mov     r14, rsi
    mov     r13, [r14 + completion.stream]
    mov     r15d, [r14 + completion.part]
    mov     r12, [rbx + conn.h2]
    test    dword [r13 + h2stream.flags], HSF_CANCELLED
    jnz     .nobody
    test    r15d, HTTPASM_PART_END
    jz      .goes_on
    and     dword [r13 + h2stream.flags], ~HSF_DEFERRED     ; the program's last word on it
    mov     dword [r13 + h2stream.exchange + exchange.state], X_RESPONDED
.goes_on:
    bt      r15d, HP_ABORT_BIT
    jc      .breaks_off
    xor     eax, eax
    mov     [rsp + PA_BLOCK], rax
    cmp     dword [r14 + completion.lent], 0
    jne     .ends_alone                     ; the word itself, and nothing with it
    mov     [rsp + PA_BLOCK], r14
    ; ebp: END_STREAM where the answer ends with this part's content, and no trailers behind it.
    xor     ebp, ebp
    test    r15d, HTTPASM_PART_END
    jz      .end_known
    cmp     dword [r14 + xpart.trailer_count], ebp
    sete    bpl
    times -(H2_FLAG_END_STREAM != 1) db 0
.end_known:
    test    r15d, HTTPASM_PART_BEGIN
    jz      .content
    ; With its end it is an answer like any other (and one that has no content ends with its head, whatever comes behind that).
    mov     rax, [r13 + h2stream.exchange + exchange.flow]
    mov     ecx, [rax + xflow.flags]
    and     ecx, XF_NO_CONTENT
    mov     edx, R_IN_PARTS
    or      ecx, ebp
    jz      .head
    mov     rdx, [r14 + completion.loan]
    test    rdx, rdx
    jz      .head
    mov     dword [rdx + loan.ends], H2_FLAG_END_STREAM
.head:
    sub     rsp, 16                         ; two arguments: aligned still
    mov     rax, [r14 + xpart.declared]
    mov     [rsp], rax
    mov     [rsp + 8], rdx
    mov     r15d, ecx                       ; (the flags are needed no more: .content knows an end by its trailers)
    mov     edx, [r14 + completion.status]
    mov     rcx, [r14 + completion.fields]
    mov     r8d, [r14 + completion.field_count]
    mov     r9, [r14 + completion.body]
    mov     rsi, r13
    mov     rdi, rbx
    call    ha_h2_respond
    add     rsp, 16
    test    eax, eax
    jnz     .no_memory
    test    r15d, r15d
    jnz     .block_over                     ; (the stream may be gone with it)
    mov     r15d, [r14 + completion.part]
    or      dword [r13 + h2stream.flags], HSF_PARTS

.content:
    mov     rsi, [r14 + completion.body_length]
    mov     rax, [r14 + completion.loan]
    test    rax, rax
    jz      .sized
    mov     rsi, [rax + loan.left]
.sized:
    mov     [rsp + PA_OCTETS], rsi
    test    rsi, rsi
    jz      .no_content
    or      rax, [r13 + h2stream.loan]
    jnz     .waits                          ; lent, or behind what waits already
    cmp     rsi, H2_MIN_FRAME_SIZE
    ja      .waits
    test    dword [rbx + conn.flags], C_WANT_WRITE | C_SEND_QUEUED
    jnz     .waits
    mov     rax, rsi
    mov     rdi, r13
    call    h2_goes_now
    cmp     rsi, [rsp + PA_OCTETS]
    jne     .waits
    xor     edi, edi                        ; no field block
    call    h2_answer_room
    test    eax, eax
    jnz     .no_memory
    mov     edi, H2_DATA
    mov     esi, ebp
    mov     edx, [r13 + h2stream.id]
    mov     rcx, [r14 + completion.body]
    mov     r8, [rsp + PA_OCTETS]
    call    h2_frame_sure
    mov     rcx, [rsp + PA_OCTETS]
    sub     [r12 + h2.send_window], rcx
    sub     [r13 + h2stream.send_window], rcx
    add     [r12 + h2.window_taken], rcx    ; (it moves for all who wait for the connection's window)
    test    ebp, ebp
    jnz     .ended
    mov     rdi, [rbx + conn.worker]
    mov     rsi, [r13 + h2stream.exchange + exchange.flow]
    add     rcx, [rsi + xflow.left]
    call    ha_flow_left
    jmp     .trailers
.waits:
    mov     rax, [r14 + completion.loan]
    test    rax, rax
    jnz     .chained
    ; (struc xpart has its own fields behind the loan's: they stay)
    mov     rdx, [r14 + completion.body]
    mov     rdi, r14
    mov     ecx, loan_size / 8
    times -(loan_size % 8 != 0) db 0
    rep     stosq                           ; (rax: 0) nobody is told when it is over
    mov     [r14 + loan.body], rdx
    mov     rcx, [rsp + PA_OCTETS]
    mov     [r14 + loan.left], rcx
    mov     [r14 + loan.size], rcx
    mov     rax, r14
    mov     qword [rsp + PA_BLOCK], 0       ; (it goes with the loan: ha_loans_tell)
.chained:
    mov     [rax + loan.ends], ebp
    mov     rcx, [r13 + h2stream.exchange + exchange.flow]
    mov     rdx, [rcx + xflow.last]
    mov     [rcx + xflow.last], rax
    test    rdx, rdx
    jz      .the_first
    mov     [rdx + loan.chain], rax
    jmp     .trailers
.the_first:
    mov     [r13 + h2stream.loan], rax
    mov     [rcx + xflow.first], rax
    mov     rdi, r13
    xor     eax, eax                        ; (nothing of it went)
    call    h2_answer_waits
    mov     rdi, r13
    call    h2_loans_wait
.trailers:
    test    r15d, HTTPASM_PART_END
    jz      .block_over
    test    ebp, ebp
    jnz     .block_over                     ; the last frame of its content ends it
    cmp     qword [r13 + h2stream.loan], 0
    jne     .tail_waits
    mov     rdi, r13
    mov     rsi, r14
    call    h2_trailers
    jmp     .block_over
.tail_waits:
    mov     rcx, [r13 + h2stream.exchange + exchange.flow]
    mov     [rcx + xflow.tail], r14
    xor     eax, eax
    xchg    rax, [rsp + PA_BLOCK]           ; (0 where that is the last loan's block)
    mov     [rcx + xflow.tail_block], rax
    jmp     .block_over
.no_content:
    test    ebp, ebp
    jz      .trailers
.ends_alone:
    mov     rax, [r13 + h2stream.exchange + exchange.flow]
    mov     rax, [rax + xflow.last]
    test    rax, rax
    jz      .empty
    mov     dword [rax + loan.ends], H2_FLAG_END_STREAM     ; (it has some left: no frame of its was planned between two turns)
    jmp     .block_over
.empty:
    ; All that it had has gone: a frame without any content says so.
    mov     edi, H2_DATA
    mov     esi, H2_FLAG_END_STREAM
    mov     edx, [r13 + h2stream.id]
    lea     rcx, [r13 + h2stream.id]        ; (any address: nothing is read there)
    xor     r8d, r8d
    call    h2_control_frame                ; (without memory for it the connection ends, and the client knows as much)
.ended:
    or      dword [r13 + h2stream.flags], HSF_END_SENT
    mov     rdi, r13
    call    h2_stream_done
.block_over:
    mov     rdi, [rsp + PA_BLOCK]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
.out:
    add     rsp, PA_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.nobody:
    ; The stream was detached: what the part brings goes nowhere, and with the last one the stream goes as well.
    mov     rdi, r14
    mov     rsi, [rbx + conn.worker]
    call    ha_part_dropped
    test    r15d, HTTPASM_PART_END
    jz      .out
    mov     rdi, r13
    call    h2_free_stream
    jmp     .out
.breaks_off:
    ; What waits does not leave any more. (The word itself lies in the flow, and goes with the stream.)
    mov     edi, [r13 + h2stream.id]
    mov     esi, [r14 + completion.body_length]     ; (the code: HTTP/2's have 32 bits)
    call    h2_stream_error
    jmp     .out
.no_memory:
    mov     rdi, [r14 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    mov     edi, [r13 + h2stream.id]
    mov     esi, H2_INTERNAL_ERROR
    call    h2_stream_error
    jmp     .block_over
.end:

; -----------------------------------------------------------------------------
; ha_h2_completion: a deferred stream's answer, posted by another thread, on the worker. A
; stream detached meanwhile (reset, or its connection closed) is freed and the answer dropped.
; A completion with status 0 is httpasm_exchange_refuse's: the stream is reset with
; REFUSED_STREAM instead of answered.
;   In: rdi = conn, rsi = the completion (fields and body inside it). The caller frees the
;   completion and adjusts conn.deferred. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
global ha_h2_completion:function hidden (ha_h2_completion.end - ha_h2_completion)
align 16
ha_h2_completion:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, [r12 + completion.stream]
    test    dword [r13 + h2stream.flags], HSF_CANCELLED
    jz      .live
    mov     rdi, [r12 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    mov     rdi, r13
    call    h2_free_stream
    jmp     .out
.live:
    and     dword [r13 + h2stream.flags], ~HSF_DEFERRED
    mov     dword [r13 + h2stream.exchange + exchange.state], X_RESPONDED
    cmp     dword [r12 + completion.status], 0
    je      .refused                        ; httpasm_exchange_refuse's: no answer has status 0
    ; What this answer needed says how large the next streams' blocks are to be (HA_H2_STREAM_LARGE): larger where one that is not long has no room beside its request in a small one, because it was lent, or lies
    ; in a block of its own, or in a larger one, past the end of a small one. (Of a HEAD's the content is counted that it has not got: nothing depends on it but the size of the next streams' blocks.)
    mov     rcx, [r12 + completion.body_length]
    mov     rdx, [r12 + completion.loan]
    mov     rsi, [rbx + conn.worker]
    cmp     rcx, HA_LOAN_LEAST
    jae     .small                          ; (its content has room in neither)
    test    rdx, rdx
    jnz     .larger
    mov     rax, [r12 + completion.body]
    add     rax, rcx
    sub     rax, r13                        ; where it ends, counted from the stream's block (one below it: past any)
    cmp     rax, HA_H2_STREAM_OCTETS
    jbe     .small
.larger:
    mov     dword [rsi + worker.large_streams], HA_H2_LARGE_FOR
    jmp     .sized
.small:
    mov     eax, [rsi + worker.large_streams]
    test    eax, eax
    jz      .sized                          ; as with nearly every answer
    dec     eax
    mov     [rsi + worker.large_streams], eax
.sized:
    sub     rsp, 16
    mov     [rsp], rcx
    mov     [rsp + 8], rdx
    mov     rdi, rbx
    mov     rsi, r13
    mov     edx, [r12 + completion.status]
    mov     rcx, [r12 + completion.fields]
    mov     r8d, [r12 + completion.field_count]
    mov     r9, [r12 + completion.body]
    call    ha_h2_respond
    add     rsp, 16
    test    eax, eax
    jz      .out
    mov     rdi, [r12 + completion.loan]    ; no memory for it: the stream is reset, and what was lent stays with this function
    mov     rsi, [rbx + conn.worker]
    call    ha_loan_over
    mov     esi, H2_INTERNAL_ERROR
    jmp     .reset
.refused:
    ; Refused unprocessed (overload): RST_STREAM(REFUSED_STREAM), which tells the client no
    ; part of the request was acted on, so it may send it again (RFC 9113 8.7). (M4 step 8) A
    ; promised stream's refusal cancels the push instead (CANCEL): the client asked for nothing
    ; it could send again, and fetches the resource itself when it wants it.
    mov     esi, H2_REFUSED_STREAM
    test    dword [r13 + h2stream.flags], HSF_PUSHED
    jz      .reset
    mov     esi, H2_CANCEL
.reset:
    mov     r12, [rbx + conn.h2]
    test    r12, r12
    jz      .out
    mov     edi, [r13 + h2stream.id]
    call    h2_stream_error
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; (M4 step 8) Server push (RFC 9113 8.4): httpasm_exchange_push's HTTP/2 side. A promised stream
; is made on the calling thread (h2_push_stream: the promised request copied and held to HTTP/2's
; request rules), then promised on the worker (h2_promise: PUSH_PROMISE on the stream pushed on,
; the promised stream "reserved (local)" under the next even id) - at once in the handler
; (ha_h2_push), or through a posted completion after a defer (ha_h2_promised). A promised stream
; is answered as any stream (ha_h2_respond: HEADERS on its id, then DATA), the client reading it
; half-closed from its HEADERS on; the client refuses one with RST_STREAM (h2_rst_stream).
; =============================================================================

; -----------------------------------------------------------------------------
; h2_settle: the streams the handler just run promised (h2.promises), each settled as h2_dispatch
; settles the exchange it ran: one the handler answered (X_RESPONDED) needs nothing more - freed
; now if it finished while the handler held it (HSF_CANCELLED: h2_close only detaches a stream
; whose handler runs); one it deferred, or deferred and had answered at once from another thread
; (X_DEFERRED, X_POSTED), is owed an answer (HSF_DEFERRED; conn.deferred, which the connection
; waits on); one left neither is cancelled - the promise will not be kept: RST_STREAM CANCEL on it
; (RFC 9113 8.4.2's own way to end a push), its exchange answered for good (X_RESPONDED: a late
; httpasm_exchange_respond on it is refused, as on any exchange whose handler returned).
;   In: rbx = conn, r12 = h2 (h2.promises not empty). Clobbers every caller-saved register; keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
h2_settle:
    push    r13
    push    r14
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r13, [r12 + h2.promises]
    mov     qword [r12 + h2.promises], 0    ; taken whole: nothing is added while settling
.next:
    test    r13, r13
    jz      .out
    mov     r14, [r13 + h2stream.promised]  ; the next, read before this one may be freed
    and     dword [r13 + h2stream.flags], ~HSF_IN_HANDLER
    mov     eax, [r13 + h2stream.exchange + exchange.state]
    cmp     eax, X_RESPONDED
    je      .answered
    cmp     eax, X_IN_HANDLER
    je      .cancel
    ; X_DEFERRED or X_POSTED (a promised exchange is never pushed on: never X_PUSHING).
    or      dword [r13 + h2stream.flags], HSF_DEFERRED
    inc     dword [rbx + conn.deferred]
    jmp     .advance
.cancel:
    ; (The state stored first means nothing to anyone: h2_close frees the stream at once, HSF_IN_HANDLER cleared above,
    ; and no reader of exchange.state comes between - mutation testing's HT4 of step 8c, equivalent; kept for the
    ; meaning, as h3_settle_promises' store, whose push stream may outlive it.)
    mov     dword [r13 + h2stream.exchange + exchange.state], X_RESPONDED
    mov     edi, [r13 + h2stream.id]
    mov     esi, H2_CANCEL
    call    h2_stream_error                 ; RST_STREAM; h2_close frees it (held by no one now)
    jmp     .advance
.answered:
    test    dword [r13 + h2stream.flags], HSF_CANCELLED
    jz      .advance
    mov     rdi, r13
    call    h2_free_stream
.advance:
    mov     r13, r14
    jmp     .next
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; h2_push_stream: a promised stream, made on the calling thread (any: of the worker's it reads
; only the exchange's request, which its caller holds). Its request - the four pseudo-fields, then
; the caller's fields with their names lower-cased - is copied into one block by ha_push_block
; (exchange.asm: HTTP/3's push makes its promised request with the same text, M4 step 8b), which
; becomes the stream's .head (.head_count records); HTTP/2's request rules then check and view it
; (httpasm_h2_request: a promised request is held to every rule a client's is - RFC9113-8.4.1-4#1,
; "a valid and complete set of request header fields"), then push's own: GET or HEAD (safe and
; cacheable, RFC9113-8.4-5#1 and 8.4.1-4#2), no Content-Length and no Expect: 100-continue (each
; announces content, and a promised request has none, RFC 9113 8.4; another expectation the rules
; refuse already, as a client's). One calloc'd h2stream; its exchange is set up as h2_dispatch's
; (no body, no trailers: valid empty pointers); flags HSF_PUSHED | HSF_END_RECEIVED |
; HSF_DISPATCHED. It has no id, no send window and no slot until h2_promise, and no room for its answer (exchange.room 0): pushes are few.
;   In: rdi = the exchange pushed on (its connection; its request's authority and scheme, when the
;   promised request names none), rsi = the promised httpasm_request. Out: rax = the stream, or 0
;   (refused, or no memory: nothing kept). Clobbers every caller-saved register; keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
align 16
h2_push_stream:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi                        ; the exchange pushed on
    call    ha_push_block                   ; (rdi, rsi as given)
    test    rax, rax
    jz      .out                            ; refused, or no memory: rax = 0, nothing kept
    mov     r12, rax                        ; the block
    mov     r13d, edx                       ; its records
    mov     edi, 1
    mov     esi, h2stream_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_stream
    mov     r14, rax
    ; The rules: the copied records held to a client's request's (httpasm_h2_request writes the
    ; view into the stream: method, target, authority and scheme pointing into the block, the
    ; regular fields after the pseudo-fields in the same array), a target's octets by this server's own word on them.
    mov     rdi, r12
    mov     esi, r13d
    lea     rdx, [r14 + h2stream.request]
    mov     rax, [rbx + exchange.conn]
    mov     rax, [rax + conn.worker]
    mov     rax, [rax + worker.server]
    mov     ecx, [rax + server.limits + httpasm_h1_limits.flags]
    call    httpasm_h2_request
    test    eax, eax
    jnz     .not_a_request
    movzx   ecx, word [r14 + h2stream.request + httpasm_request.method_id]
    cmp     ecx, HTTPASM_METHOD_GET
    je      .safe
    cmp     ecx, HTTPASM_METHOD_HEAD
    jne     .not_a_request                  ; not safe and cacheable (RFC9113-8.4-5#1)
.safe:
    ; Content announced - a Content-Length (even 0), or Expect: 100-continue, which waits to send
    ; it - is no promise: a promised request has none (RFC 9113 8.4).
    test    dword [r14 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_EXPECT_CONTINUE
    jnz     .not_a_request
    or      dword [r14 + h2stream.request + httpasm_request.flags], HTTPASM_REQUEST_PUSHED
    mov     [r14 + h2stream.head], r12
    mov     [r14 + h2stream.head_count], r13d
    mov     rcx, [rbx + exchange.conn]
    mov     [r14 + h2stream.conn], rcx      ; (its client sends nothing on it: no window of its content, .recv_window, is given)
    mov     dword [r14 + h2stream.flags], HSF_PUSHED | HSF_END_RECEIVED | HSF_DISPATCHED
    ; Its exchange, as h2_dispatch sets one up (kind EK_TCP, lengths and counts 0: calloc's).
    mov     [r14 + h2stream.exchange + exchange.conn], rcx
    mov     [r14 + h2stream.exchange + exchange.stream], r14
    lea     rcx, [r14 + h2stream.request]
    mov     [r14 + h2stream.exchange + exchange.request], rcx
    lea     rcx, [r14 + h2stream.body]      ; (0: an empty body's valid pointer)
    mov     [r14 + h2stream.exchange + exchange.body], rcx
    lea     rcx, [r14 + h2stream.tail]      ; (0: no trailers, a valid pointer)
    mov     [r14 + h2stream.exchange + exchange.trailers], rcx
    mov     rax, r14
    jmp     .out
.not_a_request:
    mov     rdi, r14
    call    free wrt ..plt
.no_stream:
    mov     rdi, r12
    call    free wrt ..plt
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; h2_promise: on the worker, promises stream rsi on stream rdi - PUSH_PROMISE (RFC 9113 6.6: the
; promised stream's id, then its request's field block from the connection's HPACK encoder;
; CONTINUATIONs past the client's frame size, on the same stream) - and makes the promised stream
; active, "reserved (local)" (5.1): the next even id (5.1.1: even, and above every id promised
; before), a send window from the client's SETTINGS_INITIAL_WINDOW_SIZE, a slot among this side's
; pushes. Refused - nothing written, nothing changed - when the connection is ending or stopping
; (H2F_CLOSING; a GOAWAY received, after which no new stream opens, RFC 9113 6.8; a graceful
; stop's notice); when the client disabled push (SETTINGS_ENABLE_PUSH 0: 6.6's MUST NOT); when the
; stream promised on is gone (detached), was promised itself, or saw our END_STREAM (6.6: only on a
; stream "open" or "half-closed (remote)"); when the client's SETTINGS_MAX_CONCURRENT_STREAMS or
; this side's HA_H2_PUSHES is reached - the promised streams counted, as each turns half-closed at
; its HEADERS (8.4.2 lets a client hold pushes off with its limit); when the even ids are spent; or
; without memory. Every frame's room in the output is reserved before the block is encoded, so a
; refusal never leaves the encoder's table ahead of what the client saw.
;   In: rbx = conn, r12 = h2, rdi = the stream promised on, rsi = the promised stream (from
;   h2_push_stream). Out: eax = 0 when promised, else 1 (refused: the promised stream untouched).
;   Clobbers every caller-saved register; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
h2_promise:
    push    rbp
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r13, rdi                        ; the stream promised on
    mov     r14, rsi                        ; the promised stream
    test    dword [r12 + h2.flags], H2F_CLOSING | H2F_GOAWAY_RECEIVED | H2F_NOTICE
    jnz     .refused
    cmp     dword [r12 + h2.push_enabled], 0
    je      .refused
    test    dword [r13 + h2stream.flags], HSF_CANCELLED | HSF_END_SENT | HSF_PUSHED
    jnz     .refused
    mov     eax, [r12 + h2.pushes]
    cmp     eax, HA_H2_PUSHES
    jae     .refused
    cmp     eax, [r12 + h2.peer_streams]
    jae     .refused
    cmp     dword [r12 + h2.next_push], 0x7FFFFFFE
    ja      .refused                        ; the even ids are spent (2^31 - 2 the last)
    call    h2_room
    test    eax, eax
    jnz     .refused
    ; The payload's bound: the promised id, then the block.
    mov     rdi, [r14 + h2stream.head]
    mov     esi, [r14 + h2stream.head_count]
    call    httpasm_hpack_encode_bound
    lea     r15, [rax + 4]
    ; Every frame's room in the output first: the payload and a frame header for each frame -
    ; one for every whole SETTINGS_MAX_FRAME_SIZE of it, and one more. (Without the refusal
    ; below a failed reservation shows only when a frame's own growth fails next - two allocation
    ; failures in a row; after one, the first frame grows the output and the promise is made
    ; where it is refused here: both answers the API allows, and the fault program fails one
    ; allocation a run - mutation testing's PR14 of step 8c, rare.)
    mov     rax, r15
    xor     edx, edx
    mov     ecx, [r12 + h2.peer_frame]
    div     rcx
    lea     rsi, [rax + rax * 8 + H2_FRAME_HEADER]
    add     rsi, r15
    mov     rdi, rbx
    call    ha_output_reserve
    test    eax, eax
    jnz     .refused
    ; The worker's h2_out holds the payload while it is framed (ha_h2_respond's scratch too).
    mov     rdi, [rbx + conn.worker]
    cmp     r15, [rdi + worker.h2_out_cap]
    jbe     .room
    mov     [rdi + worker.h2_out_cap], r15
    mov     rdi, [rdi + worker.h2_out]
    mov     rsi, r15
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_out
    mov     rdi, [rbx + conn.worker]
    mov     [rdi + worker.h2_out], rax
.room:
    mov     rdi, [rbx + conn.worker]
    mov     rbp, [rdi + worker.h2_out]
    mov     eax, [r12 + h2.next_push]
    bswap   eax
    mov     [rbp], eax                      ; the promised id (its reserved bit 0)
    mov     rdi, [r12 + h2.encoder]
    mov     rsi, [r14 + h2stream.head]
    mov     edx, [r14 + h2stream.head_count]
    lea     rcx, [rbp + 4]
    lea     r8, [r15 - 4]                   ; the room: the block's bound
    call    httpasm_hpack_encode
    test    rax, rax
    jz      .broken                         ; cannot happen: the room is the bound
    lea     r15, [rax + 4]                  ; the payload's octets
    ; PUSH_PROMISE, then CONTINUATIONs, each at most the client's frame size; END_HEADERS on the
    ; last (RFC 9113 6.6, 6.10). The room was reserved: no frame can fail for memory now.
    mov     ecx, [r12 + h2.peer_frame]
    mov     r8, r15
    cmp     r8, rcx
    cmova   r8, rcx
    xor     esi, esi
    cmp     r8, r15
    jne     .first
    mov     esi, H2_FLAG_END_HEADERS
.first:
    mov     [rsp], r8
    mov     edi, H2_PUSH_PROMISE
    mov     edx, [r13 + h2stream.id]
    mov     rcx, rbp
    call    h2_frame
    test    eax, eax
    jnz     .broken
    mov     r8, [rsp]
    add     rbp, r8
    sub     r15, r8
.continuation:
    test    r15, r15
    jz      .sent
    mov     ecx, [r12 + h2.peer_frame]
    mov     r8, r15
    cmp     r8, rcx
    cmova   r8, rcx
    xor     esi, esi
    cmp     r8, r15
    jne     .middle
    mov     esi, H2_FLAG_END_HEADERS
.middle:
    mov     [rsp], r8
    mov     edi, H2_CONTINUATION
    mov     edx, [r13 + h2stream.id]
    mov     rcx, rbp
    call    h2_frame
    test    eax, eax
    jnz     .broken
    mov     r8, [rsp]
    add     rbp, r8
    sub     r15, r8
    jmp     .continuation
.sent:
    ; The promised stream: reserved (local), active.
    mov     eax, [r12 + h2.next_push]
    mov     [r14 + h2stream.id], eax
    add     dword [r12 + h2.next_push], 2
    mov     eax, [r12 + h2.peer_window]
    mov     [r14 + h2stream.send_window], rax
    mov     rdi, r14
    call    h2_enter
    inc     dword [r12 + h2.pushes]
    xor     eax, eax
    jmp     .out
.no_out:
    mov     rdi, [rbx + conn.worker]
    mov     qword [rdi + worker.h2_out_cap], 0  ; the old buffer stays, its size unknown here
    jmp     .refused
.broken:
    ; The encoder took the block, and the client will never see it: their tables disagree from
    ; now on, and every later block would be read wrong (RFC 9113 4.3) - the connection ends.
    mov     edi, H2_INTERNAL_ERROR
    call    h2_connection_error
.refused:
    mov     eax, 1
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; ha_h2_push: httpasm_exchange_push for an HTTP/2 exchange (httpasm.h). The promised stream is made
; on the calling thread (h2_push_stream). In the handler (the exchange X_IN_HANDLER: the worker's
; thread) it is promised at once (h2_promise) and joins the handler's promises (h2.promises,
; settled when the handler returns: h2_settle), its exchange in the handler too. After a defer
; (X_DEFERRED: any thread) the promise is posted as a completion (EK_H2_PROMISE) while the
; exchange pushed on is held X_PUSHING - an answer or a push racing it from another thread fails
; rather than slip in first (the worker takes completions in posting order: the promise goes
; before any answer posted after it, its stream's own included) - and the promised exchange comes
; back deferred; the worker then promises it, or detaches it (ha_h2_promised). Nothing of the
; worker's is read off the worker: its HTTP/2 state is freed under a closing connection
; (ha_h2_free), so the posting thread judges only what it holds.
;   In: rdi = the exchange (an HTTP/2 stream's; X_IN_HANDLER or X_DEFERRED when called), rsi = the
;   promised httpasm_request. Out: rax = the promised exchange, or 0. Clobbers every caller-saved
;   register; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_push:function hidden (ha_h2_push.end - ha_h2_push)
align 16
ha_h2_push:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: rsp aligned for the calls
    mov     r13, rdi                        ; the exchange pushed on
    mov     r14, rsi                        ; the promised request
    mov     rax, [r13 + exchange.stream]
    test    dword [rax + h2stream.flags], HSF_PUSHED
    jnz     .none                           ; only a client's request pushes (RFC 9113 8.4.1)
    cmp     dword [r13 + exchange.state], X_IN_HANDLER
    je      .now
    ; Any thread: the exchange held while its promise posts.
    mov     eax, X_DEFERRED
    mov     ecx, X_PUSHING
    lock cmpxchg [r13 + exchange.state], ecx
    jnz     .none                           ; answered, or another push posting: nothing
    mov     rdi, r13
    mov     rsi, r14
    call    h2_push_stream
    test    rax, rax
    jz      .release
    mov     r15, rax                        ; the promised stream
    mov     edi, completion_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_completion
    mov     rbx, rax
    mov     rcx, [r13 + exchange.stream]
    mov     [r15 + h2stream.parent], rcx    ; deferred: it outlives the wait for the worker
    or      dword [r15 + h2stream.flags], HSF_DEFERRED
    mov     dword [r15 + h2stream.exchange + exchange.state], X_DEFERRED
    mov     rdx, [r13 + exchange.conn]
    mov     [rbx + completion.conn], rdx
    mov     [rbx + completion.stream], r15
    mov     dword [rbx + completion.kind], EK_H2_PROMISE
    xor     ecx, ecx                        ; the rest says nothing for a promise
    mov     [rbx + completion.length], rcx
    mov     [rbx + completion.fields], rcx
    mov     [rbx + completion.body], rcx
    mov     [rbx + completion.body_length], rcx
    mov     [rbx + completion.close], ecx
    mov     [rbx + completion.status], ecx
    mov     [rbx + completion.field_count], ecx
    mov     [rbx + completion.lent], ecx
    mov     rdi, [rdx + conn.worker]
.post:
    mov     rax, [rdi + worker.queue]
    mov     [rbx + completion.next], rax
    lock cmpxchg [rdi + worker.queue], rbx
    jnz     .post
    call    ha_notify_worker                ; rings only a sleeping worker (rdi = the worker)
    mov     dword [r13 + exchange.state], X_DEFERRED    ; posted: answerable again
    lea     rax, [r15 + h2stream.exchange]
    jmp     .out
.no_completion:
    mov     rdi, r15
    call    h2_free_stream
.release:
    mov     dword [r13 + exchange.state], X_DEFERRED
.none:
    xor     eax, eax
    jmp     .out
.now:
    ; The worker's thread, in the handler: promised now.
    mov     rdi, r13
    mov     rsi, r14
    call    h2_push_stream
    test    rax, rax
    jz      .none
    mov     r15, rax
    mov     rbx, [r13 + exchange.conn]
    mov     r12, [rbx + conn.h2]
    mov     rdi, [r13 + exchange.stream]
    mov     rsi, r15
    call    h2_promise
    test    eax, eax
    jnz     .refused
    or      dword [r15 + h2stream.flags], HSF_IN_HANDLER
    mov     dword [r15 + h2stream.exchange + exchange.state], X_IN_HANDLER
    mov     rax, [r12 + h2.promises]
    mov     [r15 + h2stream.promised], rax
    mov     [r12 + h2.promises], r15
    lea     rax, [r15 + h2stream.exchange]
    jmp     .out
.refused:
    mov     rdi, r15
    call    h2_free_stream
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h2_promised: a promise posted from another thread (EK_H2_PROMISE), on the worker, in posting
; order: before any answer posted after it, the promised exchange's own included. That answer is
; owed from now on (conn.deferred, which its completion counts down, as any deferred answer's: the
; connection waits for it). The promise is made (h2_promise) unless the connection is closing - a
; zombie: its HTTP/2 state is freed (ha_conn_close; it is a zombie, never freed, while the stream
; promised on is owed its own answer, which comes after this promise) - or h2_promise refuses (the
; stream promised on detached meanwhile among its reasons); then the promised stream is detached
; (HSF_CANCELLED): its answer, when it comes, is dropped and frees it (ha_h2_completion).
;   In: rdi = conn, rsi = the completion (the caller frees it). Clobbers every caller-saved
;   register; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h2_promised:function hidden (ha_h2_promised.end - ha_h2_promised)
align 16
ha_h2_promised:
    push    rbx
    push    r12
    push    r13                             ; three pushes: rsp aligned for the call
    mov     rbx, rdi
    mov     r13, [rsi + completion.stream]
    inc     dword [rbx + conn.deferred]
    mov     rdi, [r13 + h2stream.parent]
    mov     qword [r13 + h2stream.parent], 0
    test    dword [rbx + conn.flags], C_ZOMBIE
    jnz     .detach
    mov     r12, [rbx + conn.h2]
    mov     rsi, r13
    call    h2_promise
    test    eax, eax
    jz      .out
.detach:
    or      dword [r13 + h2stream.flags], HSF_CANCELLED
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
