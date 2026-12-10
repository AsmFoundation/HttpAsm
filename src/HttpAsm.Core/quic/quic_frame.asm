; =============================================================================
; quic/quic_frame.asm - QUIC's frames (M4 step 4a): reading one frame out of a packet's payload
; into a view, with every check RFC 9000 19 (and RFC 9221 4's DATAGRAM) puts on a frame's own
; encoding and RFC 9000 12.4 and 12.5 put on where a frame may appear, and writing a frame back
; from a view. The transport (quic/quic_conn.asm) reads every packet through
; httpasm_quic_frame_read; the writer is the inverse, for tests, fuzzing and callers building
; their own packets (the transport writes its frames in place, field by field).
;
; What the reader judges, and the error it answers (negated, RFC 9000 20.1's codes):
; - The type: RFC9000-12.4-18#1 says a frame type MUST take its shortest encoding (one octet for
;   every type defined so far). A known type in a longer encoding is PROTOCOL_VIOLATION - the MAY
;   of 12.4-18#2, taken: an encoder that pads a type is broken, and the strictness costs nothing.
;   A type the library does not know is FRAME_ENCODING_ERROR (RFC9000-12.4-16), whatever its
;   encoding's length: the MUST wins over the MAY.
; - Where it may appear (RFC9000-12.4-12, Table 3; RFC 9221 4): a frame its packet type does not
;   permit is PROTOCOL_VIOLATION, judged from the type alone, before its fields are read. 0-RTT
;   refuses all six frames 12.5's last paragraph lists - ACK, CRYPTO, HANDSHAKE_DONE, NEW_TOKEN,
;   PATH_RESPONSE and RETIRE_CONNECTION_ID - the last by RFC9000-12.5-3's MAY (Table 3 alone would
;   let it through), as a server may and quiche, ngtcp2 and msquic do.
; - Its fields: anything that runs past the payload's end is FRAME_ENCODING_ERROR, and so is
;   every value RFC 9000 19 forbids in the frame itself: an ACK range below packet number 0
;   (19.3.1-14), CRYPTO and STREAM data past 2^62 - 1 (19.6-7, 19.8-9; their other permitted
;   codes, CRYPTO_BUFFER_EXCEEDED and FLOW_CONTROL_ERROR, are the transport's when the data passes
;   its room or credit), an empty NEW_TOKEN (19.7-5.4.1#2), MAX_STREAMS and STREAMS_BLOCKED past
;   2^60 (19.11-5.2.1, 19.14-6.2.1), a NEW_CONNECTION_ID whose ID is not 1 to 20 octets (19.15-5.6.1)
;   or whose Retire Prior To passes its Sequence Number (19.15-9#2).
; What it leaves to the transport: who may send what (a NEW_TOKEN or HANDSHAKE_DONE received by a
; server, a DATAGRAM nobody negotiated, a stream the peer may not use), and every limit of state.
;
; The frame's octets are public once the packet is open (no secret reaches a branch here); the
; reader never reads an octet past in + length and never writes past its view.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 16
; The frames each packet type permits (RFC 9000 Table 3, 12.5; RFC 9221 4), one 32-bit mask per
; encryption level - Initial, 0-RTT, Handshake, 1-RTT - whose bit t is frame type t (0x00-0x1e)
; and whose bit 31 is DATAGRAM (0x30, 0x31).
;   Initial, Handshake: PADDING, PING, ACK, ACK_ECN, CRYPTO, CONNECTION_CLOSE (0x1c only: the "ih")
;   0-RTT: everything but ACK, ACK_ECN, CRYPTO, NEW_TOKEN, RETIRE_CONNECTION_ID, PATH_RESPONSE
;          and HANDSHAKE_DONE (Table 3's "__01" rows and 12.5's list)
;   1-RTT: everything
qf_levels:
    dd  0x1000004F                          ; Initial: bits 0, 1, 2, 3, 6, 28
    dd  0xB5FFFF33                          ; 0-RTT: bits 0, 1, 4, 5, 8-24, 26, 28, 29, 31
    dd  0x1000004F                          ; Handshake: as Initial
    dd  0xFFFFFFFF                          ; 1-RTT: all 32

; The reader's dispatch, by frame type (0x00-0x1e; DATAGRAM's two apart): offsets from the table.
align 4
qf_dispatch:
    dd  httpasm_quic_frame_read.padding - qf_dispatch       ; 0x00
    dd  httpasm_quic_frame_read.ok - qf_dispatch            ; 0x01 PING
    dd  httpasm_quic_frame_read.ack - qf_dispatch           ; 0x02
    dd  httpasm_quic_frame_read.ack - qf_dispatch           ; 0x03
    dd  httpasm_quic_frame_read.three - qf_dispatch         ; 0x04 RESET_STREAM
    dd  httpasm_quic_frame_read.two - qf_dispatch           ; 0x05 STOP_SENDING
    dd  httpasm_quic_frame_read.crypto - qf_dispatch        ; 0x06
    dd  httpasm_quic_frame_read.token - qf_dispatch         ; 0x07 NEW_TOKEN
    dd  httpasm_quic_frame_read.stream - qf_dispatch        ; 0x08-0x0f
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.stream - qf_dispatch
    dd  httpasm_quic_frame_read.one - qf_dispatch           ; 0x10 MAX_DATA
    dd  httpasm_quic_frame_read.two - qf_dispatch           ; 0x11 MAX_STREAM_DATA
    dd  httpasm_quic_frame_read.streams - qf_dispatch       ; 0x12 MAX_STREAMS (bidi)
    dd  httpasm_quic_frame_read.streams - qf_dispatch       ; 0x13 (uni)
    dd  httpasm_quic_frame_read.one - qf_dispatch           ; 0x14 DATA_BLOCKED
    dd  httpasm_quic_frame_read.two - qf_dispatch           ; 0x15 STREAM_DATA_BLOCKED
    dd  httpasm_quic_frame_read.streams - qf_dispatch       ; 0x16 STREAMS_BLOCKED (bidi)
    dd  httpasm_quic_frame_read.streams - qf_dispatch       ; 0x17 (uni)
    dd  httpasm_quic_frame_read.new_cid - qf_dispatch       ; 0x18 NEW_CONNECTION_ID
    dd  httpasm_quic_frame_read.one - qf_dispatch           ; 0x19 RETIRE_CONNECTION_ID
    dd  httpasm_quic_frame_read.path - qf_dispatch          ; 0x1a PATH_CHALLENGE
    dd  httpasm_quic_frame_read.path - qf_dispatch          ; 0x1b PATH_RESPONSE
    dd  httpasm_quic_frame_read.close - qf_dispatch         ; 0x1c CONNECTION_CLOSE
    dd  httpasm_quic_frame_read.close - qf_dispatch         ; 0x1d (application)
    dd  httpasm_quic_frame_read.ok - qf_dispatch            ; 0x1e HANDSHAKE_DONE

section .text

; -----------------------------------------------------------------------------
; ha_quic_varint_take - the core's in-register variable-length integer reader (RFC 9000 16) for
; parsers that walk a buffer with a cursor: r14 the cursor, r13 the end (exclusive).
;   Out: rax = the value, r14 moved past its encoding, CF clear; or CF set, r14 and rax as they
;   were, when the encoding runs past r13 (r14 == r13 included). Any of the four lengths is
;   accepted for any value (16: "do not need to be encoded on the minimum number of bytes").
;   Never reads past r13. Clobbers rcx, r8. (Hidden: quic_frame, quic_params, quic_packet and the
;   transport share it.)
; -----------------------------------------------------------------------------
global ha_quic_varint_take:function hidden (ha_quic_varint_take.end - ha_quic_varint_take)
align 16
ha_quic_varint_take:
    cmp     r14, r13
    jae     .short                          ; nothing left (or a cursor already past the end)
    movzx   ecx, byte [r14]
    shr     ecx, 6                          ; the length's base-2 logarithm (RFC9000-16-2)
    mov     r8d, 1
    shl     r8d, cl                         ; 1, 2, 4 or 8 octets
    add     r8, r14                         ; past the encoding
    cmp     r8, r13
    ja      .short                          ; the encoding runs past the end
    cmp     ecx, 2
    je      .four
    ja      .eight
    test    ecx, ecx
    jnz     .two
    movzx   eax, byte [r14]
    and     eax, 0x3F                       ; one octet: 6 bits of value
    mov     r14, r8
    clc
    ret
.two:
    movzx   eax, word [r14]
    rol     ax, 8                           ; network byte order
    and     eax, 0x3FFF
    mov     r14, r8
    clc
    ret
.four:
    mov     eax, [r14]
    bswap   eax
    and     eax, 0x3FFFFFFF                 ; (bit 30 is the 0b10 prefix's 0 already: the mask's
                                            ; work is bit 31 - so 0x7FFFFFFF would do the same)
    mov     r14, r8
    clc
    ret
.eight:
    mov     rax, [r14]
    bswap   rax
    shl     rax, 2                          ; the two length bits out at the top
    shr     rax, 2
    mov     r14, r8
    clc                                     ; (shr left the last bit out in CF)
    ret
.short:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_varint_put - the core's in-register variable-length integer writer: rdi the cursor,
; r13 the end (exclusive), rax the value.
;   Out: rdi moved past value's shortest encoding (1, 2, 4 or 8 octets), CF clear; or CF set,
;   nothing written and rdi as it was, when value exceeds 2^62 - 1 or the encoding does not fit
;   before r13. Clobbers rcx, rdx. (Hidden, as ha_quic_varint_take.)
; -----------------------------------------------------------------------------
global ha_quic_varint_put:function hidden (ha_quic_varint_put.end - ha_quic_varint_put)
align 16
ha_quic_varint_put:
    mov     rcx, r13
    sub     rcx, rdi                        ; the room
    jb      .refused                        ; a cursor already past the end
    cmp     rax, 63
    jbe     .one
    cmp     rax, 16383
    jbe     .two
    cmp     rax, 0x3FFFFFFF
    jbe     .four
    mov     rdx, rax
    shr     rdx, 62
    jnz     .refused                        ; past 2^62 - 1: no encoding holds it
    cmp     rcx, 8
    jb      .refused
    mov     rdx, rax
    bts     rdx, 63                         ; 0b11: eight octets
    bts     rdx, 62
    bswap   rdx
    mov     [rdi], rdx
    add     rdi, 8
    clc
    ret
.four:
    cmp     rcx, 4
    jb      .refused
    mov     edx, eax
    or      edx, 0x80000000                 ; 0b10: four octets
    bswap   edx
    mov     [rdi], edx
    add     rdi, 4
    clc
    ret
.two:
    cmp     rcx, 2
    jb      .refused
    mov     edx, eax
    or      edx, 0x4000                     ; 0b01: two octets
    rol     dx, 8
    mov     [rdi], dx
    add     rdi, 2
    clc
    ret
.one:
    test    rcx, rcx
    jz      .refused
    mov     [rdi], al                       ; 0b00: the value itself
    inc     rdi
    clc
    ret
.refused:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_frame_read(const uint8_t *in, size_t length, int level,
;                                 httpasm_quic_frame *frame)
;   Reads the frame at in[0..length) - the rest of a packet's payload - sent in a packet of
;   encryption level `level` (HTTPASM_QUIC_INITIAL, _EARLY for 0-RTT, _HANDSHAKE, _APPLICATION
;   for 1-RTT), into *frame (httpasm_abi.inc's table says which field holds what; octets fields
;   point into in). Returns the octets the frame took (a run of PADDING whole); 0 when length is
;   0 (the payload is done; *frame untouched); or a negated transport error code:
;   -HTTPASM_QUIC_PROTOCOL_VIOLATION   a frame the level does not permit, or a known type in a
;                                      longer encoding than one octet; also any level outside 0-3
;   -HTTPASM_QUIC_FRAME_ENCODING_ERROR an unknown type, a field past the payload's end, or a
;                                      value the frame's own rules forbid (the file's header)
;   On an error, frame->type holds the type when it was read, 0 when it was cut short (RFC 9000
;   19.19: a CONNECTION_CLOSE names frame type 0 for an unknown one), and the other fields are
;   unspecified. A packet whose payload holds no frame at all is the caller's PROTOCOL_VIOLATION
;   (RFC9000-12.4-3#3): this reads one frame at a time. Callee-saved registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_frame_read:function (httpasm_quic_frame_read.end - httpasm_quic_frame_read)
align 16
httpasm_quic_frame_read:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rcx                        ; the view
    mov     r12, rdi                        ; the frame's first octet
    lea     r13, [rdi + rsi]                ; the payload's end
    mov     r14, rdi                        ; the cursor
    mov     r15d, edx                       ; the level
    xor     eax, eax
    test    rsi, rsi
    jz      .done                           ; the payload is done
    ; A fresh view: no field of an earlier frame may survive into this one's - the type's included, 0
    ; until it is read: a type cut short (.long_type's .encoding) leaves it so, RFC 9000 19.19's "0 ...
    ; when the frame type is unknown" for the CONNECTION_CLOSE that names it. (M4 step 10e: unwritten,
    ; the caller's stack contents went into that frame - the quic_conn fuzzer's tiers disagreed on it
    ; once the open's tiers left different contents there.)
    xor     ecx, ecx
    mov     [rbx + httpasm_quic_frame.type], rcx
    mov     [rbx + httpasm_quic_frame.v1], rcx
    mov     [rbx + httpasm_quic_frame.v2], rcx
    mov     [rbx + httpasm_quic_frame.v3], rcx
    mov     [rbx + httpasm_quic_frame.v4], rcx
    mov     [rbx + httpasm_quic_frame.data], rcx
    mov     [rbx + httpasm_quic_frame.length], rcx
    mov     [rbx + httpasm_quic_frame.ecn], rcx
    mov     [rbx + httpasm_quic_frame.ecn + 8], rcx
    mov     [rbx + httpasm_quic_frame.ecn + 16], rcx
    movzx   eax, byte [r14]
    cmp     eax, 0x40
    jae     .long_type                      ; two octets or more
    inc     r14
    mov     [rbx + httpasm_quic_frame.type], rax
    ; The type's bit in the level masks: 0x00-0x1e itself, DATAGRAM's two bit 31, the rest
    ; unknown (0x1f-0x2f, 0x32-0x3f).
    mov     ecx, eax
    cmp     eax, HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    jbe     .known
    and     ecx, ~1
    cmp     ecx, HTTPASM_QUIC_FRAME_DATAGRAM
    jne     .encoding                       ; an unknown type (RFC9000-12.4-16)
    mov     ecx, 31
.known:
    cmp     r15d, HTTPASM_QUIC_APPLICATION
    ja      .violation                      ; no such level: nothing is permitted
    lea     rdx, [rel qf_levels]
    mov     edx, [rdx + r15 * 4]
    bt      edx, ecx
    jnc     .violation                      ; not in this packet type (RFC9000-12.4-12)
    cmp     ecx, 31
    je      .datagram
    lea     rdx, [rel qf_dispatch]
    movsxd  rcx, dword [rdx + rax * 4]
    add     rcx, rdx
    jmp     rcx

.long_type:
    ; A type in two, four or eight octets. A value the library knows (all are below 0x40) is a
    ; longer encoding than necessary: PROTOCOL_VIOLATION (RFC9000-12.4-18#2). Anything else -
    ; a value it does not know, in whatever length - is FRAME_ENCODING_ERROR (12.4-16), and so is
    ; a type cut short.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.type], rax
    cmp     rax, HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    jbe     .violation
    mov     rcx, rax
    and     rcx, ~1
    cmp     rcx, HTTPASM_QUIC_FRAME_DATAGRAM
    je      .violation
    jmp     .encoding

.padding:
    ; PADDING (19.1): the run of 0x00 octets from here, taken whole - a padded Initial's
    ; thousand-odd octets are one view, eight at a time.
.pad_wide:
    lea     rax, [r14 + 8]
    cmp     rax, r13
    ja      .pad_narrow                     ; fewer than eight left
    mov     rax, [r14]
    test    rax, rax
    jnz     .pad_stop
    add     r14, 8
    jmp     .pad_wide
.pad_stop:
    bsf     rax, rax                        ; the first non-zero octet's lowest bit
    shr     eax, 3                          ; its octet within the eight
    add     r14, rax
    jmp     .pad_done
.pad_narrow:
    cmp     r14, r13
    jae     .pad_done
    cmp     byte [r14], 0
    jne     .pad_done
    inc     r14
    jmp     .pad_narrow
.pad_done:
    mov     rax, r14
    sub     rax, r12
    mov     [rbx + httpasm_quic_frame.v1], rax
    jmp     .ok

.ack:
    ; ACK (19.3): Largest Acknowledged, ACK Delay, ACK Range Count, First ACK Range, the ranges,
    ; and ACK_ECN's three counts. Every packet number the ranges name must be 0 or more
    ; (RFC9000-19.3.1-14): First ACK Range at most Largest, each Gap and Range within what is left.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    mov     r15, rax                        ; the smallest acknowledged so far (after the first range)
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v2], rax
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v3], rax
    mov     rdx, rax                        ; the ranges left
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v4], rax
    sub     r15, rax
    jb      .encoding                       ; the first range reaches below 0
    ; Each Gap / ACK Range Length pair takes two octets at least: a count the payload cannot
    ; hold fails at once, so a count near 2^62 costs nothing to refuse.
    mov     rax, r13
    sub     rax, r14
    shr     rax, 1
    cmp     rdx, rax
    ja      .encoding
    mov     [rbx + httpasm_quic_frame.data], r14
    mov     rsi, r14                        ; the ranges' first octet
.ack_range:
    test    rdx, rdx
    jz      .ack_ranges_done
    call    ha_quic_varint_take             ; Gap: the unacknowledged packets below, less one
    jc      .encoding
    add     rax, 2                          ; the next range's largest = smallest - gap - 2
    sub     r15, rax
    jb      .encoding                       ; below 0
    call    ha_quic_varint_take             ; ACK Range Length: the range's packets, less one
    jc      .encoding
    sub     r15, rax
    jb      .encoding                       ; below 0
    dec     rdx
    jmp     .ack_range
.ack_ranges_done:
    mov     rax, r14
    sub     rax, rsi
    mov     [rbx + httpasm_quic_frame.length], rax
    cmp     qword [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_FRAME_ACK_ECN
    jne     .ok
    call    ha_quic_varint_take             ; ECT0 Count (19.3.2)
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.ecn], rax
    call    ha_quic_varint_take             ; ECT1 Count
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.ecn + 8], rax
    call    ha_quic_varint_take             ; ECN-CE Count
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.ecn + 16], rax
    jmp     .ok

.three:
    ; RESET_STREAM (19.4): Stream ID, Application Protocol Error Code, Final Size.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v2], rax
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v3], rax
    jmp     .ok

.two:
    ; STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED: two integers.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v2], rax
    jmp     .ok

.one:
    ; MAX_DATA, DATA_BLOCKED, RETIRE_CONNECTION_ID: one integer.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    jmp     .ok

.streams:
    ; MAX_STREAMS, STREAMS_BLOCKED (19.11, 19.14): a count of streams, 2^60 at most - a larger
    ; one names stream IDs past 2^62 - 1 (RFC9000-19.11-5.2.1, 19.14-6.2.1).
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    mov     rcx, HTTPASM_QUIC_STREAMS_MAX
    cmp     rax, rcx
    ja      .encoding
    jmp     .ok

.crypto:
    ; CRYPTO (19.6): Offset, Length, the data - which may not reach past 2^62 - 1 (19.6-7).
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    mov     rsi, rax                        ; the offset
    call    ha_quic_varint_take
    jc      .encoding
    jmp     .data_offset

.stream:
    ; STREAM (19.8): Stream ID, Offset when OFF (else 0), Length when LEN (else the payload's
    ; rest), the data - which may not reach past 2^62 - 1 (19.8-9).
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    xor     esi, esi
    test    byte [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_STREAM_OFF
    jz      .stream_length
    call    ha_quic_varint_take
    jc      .encoding
    mov     rsi, rax
    mov     [rbx + httpasm_quic_frame.v2], rax
.stream_length:
    mov     rax, r13
    sub     rax, r14                        ; without LEN: everything left
    test    byte [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_STREAM_LEN
    jz      .data_offset
    call    ha_quic_varint_take
    jc      .encoding
.data_offset:
    ; rax = the data's length, rsi = its offset: within 2^62 - 1 together (and within the
    ; payload: .octets checks that for every octets field).
    mov     rcx, HTTPASM_QUIC_VARINT_MAX
    sub     rcx, rsi                        ; (rsi <= 2^62 - 1: no borrow)
    cmp     rax, rcx
    ja      .encoding                       ; offset + length past 2^62 - 1
    jmp     .octets

.token:
    ; NEW_TOKEN (19.7): Token Length, the token - never empty (RFC9000-19.7-5.4.1#2).
    call    ha_quic_varint_take
    jc      .encoding
    test    rax, rax
    jz      .encoding
    jmp     .counted

.close:
    ; CONNECTION_CLOSE (19.19): Error Code, Frame Type (0x1c only), Reason Phrase Length, the
    ; reason.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    cmp     qword [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    jne     .close_reason
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v2], rax
.close_reason:
    call    ha_quic_varint_take
    jc      .encoding
    jmp     .counted

.datagram:
    ; DATAGRAM (RFC 9221 4): 0x30 the payload's rest, 0x31 a Length first.
    mov     rax, r13
    sub     rax, r14
    test    byte [rbx + httpasm_quic_frame.type], 1
    jz      .octets
    call    ha_quic_varint_take
    jc      .encoding
    jmp     .counted

.new_cid:
    ; NEW_CONNECTION_ID (19.15): Sequence Number, Retire Prior To (at most the sequence:
    ; 19.15-9#2), Length (1 to 20: 19.15-5.6.1), the ID, a 16-octet Stateless Reset Token.
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v1], rax
    mov     rsi, rax
    call    ha_quic_varint_take
    jc      .encoding
    mov     [rbx + httpasm_quic_frame.v2], rax
    cmp     rax, rsi
    ja      .encoding                       ; retiring past its own sequence number
    cmp     r14, r13
    jae     .encoding                       ; no Length
    movzx   eax, byte [r14]
    inc     r14
    lea     ecx, [rax - 1]
    cmp     ecx, HTTPASM_QUIC_CID_MAX - 1
    ja      .encoding                       ; 0, or over 20
    mov     rcx, r13
    sub     rcx, r14
    lea     rdx, [rax + 16]
    cmp     rdx, rcx
    ja      .encoding                       ; the ID and its token past the payload
    mov     [rbx + httpasm_quic_frame.data], r14
    mov     [rbx + httpasm_quic_frame.length], rax
    add     r14, rdx
    jmp     .ok

.path:
    ; PATH_CHALLENGE, PATH_RESPONSE (19.17, 19.18): eight octets of data.
    mov     eax, 8
    jmp     .octets

.counted:
.octets:
    ; rax octets at the cursor - a declared length (.counted), STREAM's or DATAGRAM's rest,
    ; PATH_*'s eight - checked against the payload here, once for every octets field: the view's
    ; octets field, and the frame's end.
    mov     rcx, r13
    sub     rcx, r14
    cmp     rax, rcx
    ja      .encoding                       ; past the payload
    mov     [rbx + httpasm_quic_frame.data], r14
    mov     [rbx + httpasm_quic_frame.length], rax
    add     r14, rax
.ok:
    mov     rax, r14
    sub     rax, r12                        ; the frame's octets
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.violation:
    mov     rax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .done
.encoding:
    mov     rax, -HTTPASM_QUIC_FRAME_ENCODING_ERROR
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_frame_write(const httpasm_quic_frame *frame, uint8_t *out, size_t capacity)
;   Writes the frame *frame describes - the inverse of httpasm_quic_frame_read, the same fields -
;   to out[0..capacity): the type's one octet, then its fields in order, every integer in its
;   shortest encoding. PADDING writes v1 zeros (at least one); ACK's ranges are copied as given
;   (data/length, already encoded; v3 says how many pairs they hold - not checked against them);
;   STREAM writes Offset and Length as its type's OFF and LEN bits ask (offset 0 written when OFF
;   is set) and its data; NEW_CONNECTION_ID its ID's length octet, the ID and the 16 octets after
;   it in data; PATH_* the 8 octets at data; DATAGRAM_LEN a Length, DATAGRAM none. Returns the
;   octets written; -1 (out's contents unspecified) when the frame does not fit, its type is not
;   one the reader knows, an integer exceeds 2^62 - 1, or a length breaks the frame's own rule
;   (an empty NEW_TOKEN, a NEW_CONNECTION_ID's ID outside 1-20 octets, PATH_* data not 8 octets,
;   PADDING of 0 octets). What the reader refuses for its values (ranges below 0, sums past
;   2^62 - 1, counts past 2^60) is written as given: a test's malformed frame. out must not
;   overlap the frame's octets fields. Callee-saved registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_frame_write:function (httpasm_quic_frame_write.end - httpasm_quic_frame_write)
align 16
httpasm_quic_frame_write:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi                        ; the view
    mov     r12, rsi                        ; out
    lea     r13, [rsi + rdx]                ; out's end
    mov     rdi, rsi                        ; the cursor
    mov     rax, [rbx + httpasm_quic_frame.type]
    cmp     rax, HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    jbe     .known
    mov     rcx, rax
    and     rcx, ~1
    cmp     rcx, HTTPASM_QUIC_FRAME_DATAGRAM
    jne     .refused
.known:
    cmp     rdi, r13
    jae     .refused                        ; no room for the type
    mov     [rdi], al
    inc     rdi
    cmp     eax, HTTPASM_QUIC_FRAME_PADDING
    je      .padding
    cmp     eax, HTTPASM_QUIC_FRAME_PING
    je      .ok
    cmp     eax, HTTPASM_QUIC_FRAME_ACK_ECN
    jbe     .ack
    cmp     eax, HTTPASM_QUIC_FRAME_RESET_STREAM
    je      .three
    cmp     eax, HTTPASM_QUIC_FRAME_STOP_SENDING
    je      .two
    cmp     eax, HTTPASM_QUIC_FRAME_CRYPTO
    je      .crypto
    cmp     eax, HTTPASM_QUIC_FRAME_NEW_TOKEN
    je      .token
    cmp     eax, HTTPASM_QUIC_FRAME_MAX_DATA
    jb      .stream                         ; 0x08-0x0f
    je      .one
    cmp     eax, HTTPASM_QUIC_FRAME_MAX_STREAM_DATA
    je      .two
    cmp     eax, HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED
    je      .two
    cmp     eax, HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID
    jb      .one                            ; MAX_STREAMS, DATA_BLOCKED, STREAMS_BLOCKED
    je      .new_cid
    cmp     eax, HTTPASM_QUIC_FRAME_RETIRE_CONNECTION_ID
    je      .one
    cmp     eax, HTTPASM_QUIC_FRAME_PATH_RESPONSE
    jbe     .path
    cmp     eax, HTTPASM_QUIC_FRAME_APPLICATION_CLOSE
    jbe     .close
    cmp     eax, HTTPASM_QUIC_FRAME_HANDSHAKE_DONE
    je      .ok
    ; DATAGRAM: its data, with a Length first under 0x31.
    test    al, 1
    jz      .octets
    mov     rax, [rbx + httpasm_quic_frame.length]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .octets

.padding:
    ; v1 zeros in all, the type octet the first.
    mov     rcx, [rbx + httpasm_quic_frame.v1]
    test    rcx, rcx
    jz      .refused
    dec     rcx                             ; the type was the first zero
    mov     rax, r13
    sub     rax, rdi
    cmp     rcx, rax
    ja      .refused
    xor     eax, eax
    rep     stosb
    jmp     .ok

.ack:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v3]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v4]
    call    ha_quic_varint_put
    jc      .refused
    call    .copy                           ; the ranges as given
    jc      .refused
    cmp     qword [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_FRAME_ACK_ECN
    jne     .ok
    mov     rax, [rbx + httpasm_quic_frame.ecn]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.ecn + 8]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.ecn + 16]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .ok

.three:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v3]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .ok

.two:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .ok

.one:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .ok

.crypto:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    jmp     .counted

.token:
    cmp     qword [rbx + httpasm_quic_frame.length], 0
    je      .refused                        ; never empty (RFC9000-19.7-5.4.1#1)
    jmp     .counted

.stream:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    test    byte [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_STREAM_OFF
    jz      .stream_length
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
.stream_length:
    test    byte [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_STREAM_LEN
    jz      .octets
    jmp     .counted

.new_cid:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
    mov     rax, [rbx + httpasm_quic_frame.length]
    lea     rcx, [rax - 1]
    cmp     rcx, HTTPASM_QUIC_CID_MAX - 1
    ja      .refused                        ; 1 to 20 octets (RFC9000-19.15-5.6.1)
    cmp     rdi, r13
    jae     .refused
    mov     [rdi], al
    inc     rdi
    lea     rcx, [rax + 16]                 ; the ID and its token, together
    mov     rax, r13
    sub     rax, rdi
    cmp     rcx, rax
    ja      .refused
    mov     rsi, [rbx + httpasm_quic_frame.data]
    rep     movsb
    jmp     .ok

.path:
    cmp     qword [rbx + httpasm_quic_frame.length], 8
    jne     .refused
    jmp     .octets

.close:
    mov     rax, [rbx + httpasm_quic_frame.v1]
    call    ha_quic_varint_put
    jc      .refused
    cmp     qword [rbx + httpasm_quic_frame.type], HTTPASM_QUIC_FRAME_CONNECTION_CLOSE
    jne     .counted
    mov     rax, [rbx + httpasm_quic_frame.v2]
    call    ha_quic_varint_put
    jc      .refused
.counted:
    ; A Length field, then the octets.
    mov     rax, [rbx + httpasm_quic_frame.length]
    call    ha_quic_varint_put
    jc      .refused
.octets:
    call    .copy
    jc      .refused
.ok:
    mov     rax, rdi
    sub     rax, r12
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .done

; .copy: frame->length octets from frame->data to the cursor; CF set (nothing copied) when they
; do not fit. Clobbers rax, rcx, rsi.
.copy:
    mov     rcx, [rbx + httpasm_quic_frame.length]
    mov     rax, r13
    sub     rax, rdi
    cmp     rcx, rax
    ja      .copy_refused
    mov     rsi, [rbx + httpasm_quic_frame.data]
    rep     movsb
    clc
    ret
.copy_refused:
    stc
    ret
.end:
