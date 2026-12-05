; =============================================================================
; quic/quic_wire.asm - QUIC's integers on the wire (M4 step 2): the variable-length integer
; encoding (RFC 9000 16) that every frame, transport parameter and long header length uses, and
; packet numbers (RFC 9000 17.1, A.2, A.3): how many octets a packet number takes on the wire,
; and how a receiver turns the truncated octets back into the full number.
;
; Variable-length integers: the first octet's two most significant bits give the encoding's
; length - 1, 2, 4 or 8 octets for values up to 2^6 - 1, 2^14 - 1, 2^30 - 1 and 2^62 - 1 - and
; the rest of the octets, in network byte order, the value (RFC9000-16-2: "The QUIC
; variable-length integer encoding reserves the two most significant bits of the first byte to
; encode the base-2 logarithm of the integer encoding length in bytes"). The writer always takes
; the shortest encoding; the reader accepts any (RFC 9000 16: values "do not need to be encoded
; on the minimum number of bytes necessary", the frame type excepted, which the frame parser
; judges: it learns the length the reader took).
;
; Packet numbers: the sender sends the least significant octets, enough for "more than twice as
; large a range as the difference between the largest acknowledged packet number and the
; packet number being sent" (RFC9000-17.1-4#1). That MUST is what httpasm_quic_pn_length
; implements, not Appendix A.2's sample, whose real-valued log2 gives one octet too few when the
; difference is a power of two (128 unacknowledged numbers: 8 bits represent a range of 256,
; which is not more than twice 128); both of A.2's own examples come out the same either way.
; The receiver's reconstruction is A.3's DecodePacketNumber, its comparisons done signed (the
; pseudocode's integers are unbounded: candidate <= expected - half_window must be false, not
; wrap, when expected is smaller than the half window).
;
; Every function here is a leaf with no frame and no secret: the octets and numbers are public
; once header protection is off (the packet number's recovery from protected octets, which must
; not branch on them, is quic/quic_protect.asm's).
; =============================================================================
default rel
%include "httpasm_core.inc"

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_varint_read(const uint8_t *in, size_t length, uint64_t *value)
;   The variable-length integer at in[0..length) (RFC 9000 16): *value gets it and the return
;   is the octets the encoding took (1, 2, 4 or 8). Returns 0 - *value untouched - when length
;   is 0 or shorter than the length the first octet announces (a truncated frame or parameter:
;   the caller's FRAME_ENCODING_ERROR or TRANSPORT_PARAMETER_ERROR). Reads no octet past
;   in[length - 1]. A leaf: clobbers rax, rcx, r8.
; -----------------------------------------------------------------------------
global httpasm_quic_varint_read:function (httpasm_quic_varint_read.end - httpasm_quic_varint_read)
align 16
httpasm_quic_varint_read:
    test    rsi, rsi
    jz      .short
    movzx   ecx, byte [rdi]
    shr     ecx, 6                          ; the length's base-2 logarithm (RFC9000-16-2)
    mov     eax, 1
    shl     eax, cl                         ; 1, 2, 4 or 8 octets
    cmp     rsi, rax
    jb      .short                          ; the encoding runs past the input
    cmp     ecx, 2
    je      .four
    ja      .eight
    test    ecx, ecx
    jnz     .two
    movzx   r8d, byte [rdi]                 ; one octet: 6 bits of value
    and     r8d, 0x3F
    mov     [rdx], r8
    ret
.two:
    movzx   r8d, word [rdi]
    rol     r8w, 8                          ; network byte order
    and     r8d, 0x3FFF
    mov     [rdx], r8
    ret
.four:
    mov     r8d, [rdi]
    bswap   r8d
    and     r8d, 0x3FFFFFFF
    mov     [rdx], r8
    ret
.eight:
    mov     r8, [rdi]
    bswap   r8
    shl     r8, 2                           ; the two length bits out at the top
    shr     r8, 2
    mov     [rdx], r8
    ret
.short:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_quic_varint_size(uint64_t value)
;   The octets of value's shortest encoding (1, 2, 4 or 8), or 0 when value exceeds 2^62 - 1,
;   the largest the encoding holds (RFC 9000 16, Table 4). A leaf: clobbers rax.
; -----------------------------------------------------------------------------
global httpasm_quic_varint_size:function (httpasm_quic_varint_size.end - httpasm_quic_varint_size)
align 16
httpasm_quic_varint_size:
    mov     eax, 1
    cmp     rdi, 63
    jbe     .done
    mov     eax, 2
    cmp     rdi, 16383
    jbe     .done
    mov     eax, 4
    cmp     rdi, 0x3FFFFFFF
    jbe     .done
    mov     eax, 8
    shr     rdi, 62                         ; any of the top two bits set: too large
    jz      .done
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_quic_varint_write(uint8_t *out, size_t capacity, uint64_t value)
;   Writes value's shortest encoding (RFC 9000 16) to out and returns its octets (1, 2, 4 or 8);
;   returns 0 - nothing written - when value exceeds 2^62 - 1 or the encoding does not fit in
;   capacity. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_quic_varint_write:function (httpasm_quic_varint_write.end - httpasm_quic_varint_write)
align 16
httpasm_quic_varint_write:
    cmp     rdx, 63
    jbe     .one
    cmp     rdx, 16383
    jbe     .two
    cmp     rdx, 0x3FFFFFFF
    jbe     .four
    mov     rax, rdx
    shr     rax, 62
    jnz     .refused                        ; past 2^62 - 1: no encoding holds it
    cmp     rsi, 8
    jb      .refused
    bts     rdx, 63                         ; 0b11: eight octets
    bts     rdx, 62
    bswap   rdx
    mov     [rdi], rdx
    mov     eax, 8
    ret
.four:
    cmp     rsi, 4
    jb      .refused
    or      edx, 0x80000000                 ; 0b10: four octets
    bswap   edx
    mov     [rdi], edx
    mov     eax, 4
    ret
.two:
    cmp     rsi, 2
    jb      .refused
    or      edx, 0x4000                     ; 0b01: two octets
    rol     dx, 8
    mov     [rdi], dx
    mov     eax, 2
    ret
.one:
    test    rsi, rsi
    jz      .refused
    mov     [rdi], dl                       ; 0b00: the value itself
    mov     eax, 1
    ret
.refused:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_quic_pn_length(uint64_t full, int64_t largest_acked)
;   The octets (1 to 4) to send packet number `full` with, when the largest packet number the
;   peer has acknowledged in this space is largest_acked (-1: none yet).
;   - None acknowledged: the whole number, not truncated (RFC9000-17.1-3): enough bits for full
;     itself plus one (A.2's num_unacked = full + 1).
;   - Else "more than twice as large a range as the difference" (RFC9000-17.1-4#1): bits = the
;     difference's bit length + 1, whose range 2^bits exceeds twice the difference.
;   Past 4 octets' reach (more than 2^31 - 1 numbers unacknowledged, which the transport never
;   lets happen: its congestion window is far smaller) the answer stays 4. The caller sends
;   full's low octets; httpasm_quic_pn_decode recovers it. full must exceed largest_acked.
;   A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_quic_pn_length:function (httpasm_quic_pn_length.end - httpasm_quic_pn_length)
align 16
httpasm_quic_pn_length:
    cmp     rdi, rsi
    jle     .one                            ; full <= largest_acked (signed, -1 being none): a
                                            ; caller's mistake; one octet, the least harm
    mov     rax, rdi
    sub     rax, rsi                        ; the difference (full + 1 when none acknowledged)
    bsr     rcx, rax                        ; the difference's bit length - 1
    add     ecx, 2                          ; bits = bit length + 1
    add     ecx, 7
    shr     ecx, 3                          ; octets = ceil(bits / 8)
    mov     eax, 4
    cmp     ecx, eax
    cmovb   eax, ecx
    ret
.one:
    mov     eax, 1
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_quic_pn_decode(int64_t largest, uint64_t truncated, size_t octets)
;   The full packet number of a packet that carried `truncated` in `octets` octets (1 to 4),
;   the largest packet number processed in its space so far being `largest` (-1: none yet):
;   RFC 9000 A.3's DecodePacketNumber, the number in the window of 2^(8 * octets) centred on
;   largest + 1 (RFC 9000 17.1: "the closest to one greater than the largest packet number
;   received"), within 0 .. 2^62 - 1. truncated's bits above the window are ignored; octets
;   outside 1..4 are taken as 4. Branch-free: cmov picks the candidate, so the time depends on
;   nothing at all. A leaf: clobbers rax, rcx, rdx, rsi, r8, r9, r10, r11.
;   One rule past A.3's sample (found by tests/fuzz/quic_protect.c, M4 step 2): when largest is
;   2^62 - 1, the space's last number, expected is 2^62 itself and A.3 can answer a candidate at
;   or past 2^62, which is no packet number (RFC 9000 12.3: they are limited to 0 .. 2^62 - 1, and
;   a sender stops at the last); such a candidate steps down a window, to the one number in reach
;   that can exist. For any other largest the candidate is already below 2^62 (expected & ~mask
;   is a multiple of the window at most 2^62 - window), so the answers are A.3's.
; -----------------------------------------------------------------------------
global httpasm_quic_pn_decode:function (httpasm_quic_pn_decode.end - httpasm_quic_pn_decode)
align 16
httpasm_quic_pn_decode:
    lea     rcx, [rdx - 1]
    cmp     rcx, 3
    mov     ecx, 4
    cmovbe  ecx, edx                        ; octets, 4 when out of range
    shl     ecx, 3                          ; pn_nbits
    mov     r8d, 1
    shl     r8, cl                          ; pn_win (at most 2^32)
    lea     r9, [r8 - 1]                    ; pn_mask
    and     rsi, r9                         ; the truncated bits alone
    mov     r10, r8
    shr     r10, 1                          ; pn_hwin
    lea     rax, [rdi + 1]                  ; expected_pn = largest + 1 (0 when none)
    mov     rdx, r9
    not     rdx
    and     rdx, rax
    or      rdx, rsi                        ; candidate = (expected & ~mask) | truncated
    ; Too low: candidate <= expected - hwin (signed: false when expected < hwin) and
    ; candidate < 2^62 - win: candidate + win. The second test is A.3's own and kept so the code
    ; reads as A.3 does, though the step-down below makes it redundant: a candidate it refuses is
    ; at least 2^62 - win, and adding win would only take it to 2^62 or past, which the step-down
    ; brings back to the candidate itself (mutation M4 step 2: W8, setl -> setle, survives as an
    ; equivalent for exactly this reason).
    mov     r11, rax
    sub     r11, r10                        ; expected - hwin, possibly negative
    mov     rcx, rdx
    add     rcx, r8                         ; candidate + win
    mov     rsi, 1
    shl     rsi, 62
    sub     rsi, r8                         ; 2^62 - win
    xor     r9d, r9d
    cmp     rdx, r11
    setle   r9b                             ; candidate <= expected - hwin (signed)
    xor     edi, edi
    cmp     rdx, rsi
    setl    dil                             ; candidate < 2^62 - win
    and     r9d, edi
    ; Too high: candidate > expected + hwin and candidate >= win: candidate - win. (At candidate
    ; == win exactly the first test never holds: candidate's high bits are expected's, so expected
    ; is at least win and expected + hwin exceeds it; mutation W10, setge -> setg, is therefore an
    ; equivalent, and the second test only keeps the answer from going below 0.)
    lea     r11, [rax + r10]                ; expected + hwin
    mov     rsi, rdx
    sub     rsi, r8                         ; candidate - win
    xor     edi, edi
    cmp     rdx, r11
    setg    dil                             ; candidate > expected + hwin
    xor     eax, eax
    cmp     rdx, r8
    setge   al                              ; candidate >= win
    and     eax, edi
    ; The low case wins when both hold (A.3 tests it first; both cannot hold at once, since
    ; expected - hwin < expected + hwin).
    test    eax, eax
    cmovnz  rdx, rsi
    test    r9d, r9d
    cmovnz  rdx, rcx
    ; Past A.3: an answer at or beyond 2^62 (largest = 2^62 - 1 only) steps down a window, into
    ; the space (this function's header).
    mov     rcx, rdx
    sub     rcx, r8                         ; answer - win
    mov     rsi, 1
    shl     rsi, 62
    cmp     rdx, rsi
    cmovae  rdx, rcx
    mov     rax, rdx
    ret
.end:
