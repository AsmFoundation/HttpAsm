; =============================================================================
; tls/compression.asm - TLS certificate compression (RFC 8879; M2 step 4g) for both roles: what a
; configuration precompresses at init, the compress_certificate extension we offer and the one we
; read, the message a sender picks, and the CompressedCertificate a receiver takes.
;
; Sending: a configuration's .compression names the algorithms (HTTPASM_TLS_COMPRESS_*); its init
; compresses each Certificate message it built - the plain one and, with a delegated credential
; (4f3), the credential's - once in each, into the caller's buffer after them, keeping a
; CompressedCertificate only when it is smaller than the message it stands for (RFC 8879 4: a
; sender MAY compress; one that gains nothing is not worth the peer's decompression). A handshake
; then sends, in place of the Certificate, the smallest of those messages whose algorithm the
; peer's compress_certificate listed (4: "MUST be one of the algorithms listed in the peer's
; compress_certificate extension"); none listed, none made: the Certificate as it is. The
; messages are made for the handshake's empty certificate_request_context, so a post-handshake
; answer under a context of its own goes uncompressed (4's MAY): compressing at that point would
; cost an encoder's stack and time inside httpasm_tls13_receive for a message a client sends
; rarely. An answer to a request with an empty context (a server may make one) is compressed.
;
; Receiving: our compress_certificate (the client's in its ClientHello, the server's in every
; CertificateRequest) lists the configuration's algorithms; a CompressedCertificate in the
; Certificate's place is then read whole (decode_error for any field cut short, an empty
; compressed_certificate_message<1..2^24-1>, or octets after it), its algorithm one we listed
; (illegal_parameter otherwise; the message itself, when we listed none, is unexpected_message:
; the callers' state rules), its uncompressed_length held to the limit a Certificate message has
; (RFC 8879 5: "the same limit as if no compression were used" - the reassembly span, max_message:
; illegal_parameter, the engine's answer to any message past it), and decompressed into the
; peer-chain span with exactly uncompressed_length octets of room, so no decoder writes past the
; announced length (5's MUST); a stream that does not decode, would pass that room, or ends short
; of it is bad_certificate (4's MUSTs). The decoded body is then taken as the Certificate it
; replaces (5: "processed as if it were encoded without being compressed") by the callers, while
; the transcript hashes the CompressedCertificate as it came: the handshake's messages are the
; ones sent.
;
; Memory: decompression is bounded by its output (the announced length, within max_message), and
; by each decoder's working memory - Brotli's 56 KiB of prefix codes and context maps (more:
; -3, then bad_certificate here) - all on the stack: about 60 KiB more stack under
; httpasm_tls13_receive (RFC 8879 5's SHOULD: bounded memory).
;
; Nothing here is secret: certificates are public, and the peer's messages were declassified
; when they arrived (tls/engine.asm). The encoders and decoders take no constant-time care.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_zlib_compress
extern httpasm_zlib_compress_bound
extern httpasm_zlib_decompress
extern httpasm_brotli_compress
extern httpasm_brotli_compress_bound
extern httpasm_brotli_decompress
extern httpasm_zstd_compress
extern httpasm_zstd_compress_bound
extern httpasm_zstd_decompress
extern ha_tls_config_variant                ; (7c: tls/config.asm - the variants' places)

; CM_U24 address: the uint24 in edx (under 2^24) stored big-endian at address (three octets).
; Clobbers edx.
%macro CM_U24 1
    bswap   edx
    shr     edx, 8                          ; its octets reversed: the high one lowest
    mov     [%1], dx
    shr     edx, 16
    mov     [%1 + 2], dl
%endmacro

; CM_LOAD24 reg32, address, rN: reg32 = the big-endian uint24 at address, through the scratch
; register rN (r8-r15, named by its 64-bit name: its d and w forms are taken). Clobbers rN.
%macro CM_LOAD24 3
    movzx   %1, byte [%2]
    shl     %1, 16
    movzx   %3 %+ d, word [%2 + 1]
    rol     %3 %+ w, 8                      ; the word's two octets swapped: big-endian read
    or      %1, %3 %+ d
%endmacro

section .text

; -----------------------------------------------------------------------------
; ha_tls_compress_room: rbx = a configuration (either role's; .compression checked by
;   ha_tls_config_names) whose .certificate_length, credential and (7c) .stapled are set ->
;   rax = the octets the CompressedCertificate messages may need in the caller's buffer: for each
;   variant made (ha_tls_config_variant's: the Certificate message, the credential's, - 7c - their
;   stapled twins and - 8c - the SCT twins of the four) and each algorithm .compression enables,
;   HTTPASM_TLS_COMPRESSED_HEAD and the algorithm's encoder bound over the message's body (its
;   octets after the 4-octet header) - what ha_tls_compress_chain is then sure to find; 0 when
;   .compression is 0. Every body is within a uint24 (ha_tls_config_chain's checks first), so
;   the sum cannot overflow. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_compress_room:function hidden (ha_tls_compress_room.end - ha_tls_compress_room)
align 16
ha_tls_compress_room:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; (four pushes + 8: rsp 16-aligned at the calls)
    xor     r12d, r12d                      ; the sum
    mov     r14d, [rbx + httpasm_tls13_server_config.compression]
    test    r14d, r14d
    jz      .done
    xor     r15d, r15d                      ; the variant
.message:
    mov     eax, r15d
    mov     rdi, rbx                        ; (the helper takes the configuration in rdi)
    call    ha_tls_config_variant           ; -> rdx = its octets (0: not made)
    test    rdx, rdx
    jz      .measured
    lea     r13, [rdx - 4]                  ; its body: what each algorithm compresses
    test    r14d, HTTPASM_TLS_COMPRESS_ZLIB
    jz      .brotli
    mov     rdi, r13
    call    httpasm_zlib_compress_bound
    lea     r12, [r12 + rax + HTTPASM_TLS_COMPRESSED_HEAD]
.brotli:
    test    r14d, HTTPASM_TLS_COMPRESS_BROTLI
    jz      .zstd
    mov     rdi, r13
    call    httpasm_brotli_compress_bound
    lea     r12, [r12 + rax + HTTPASM_TLS_COMPRESSED_HEAD]
.zstd:
    test    r14d, HTTPASM_TLS_COMPRESS_ZSTD
    jz      .measured
    mov     rdi, r13
    call    httpasm_zstd_compress_bound
    lea     r12, [r12 + rax + HTTPASM_TLS_COMPRESSED_HEAD]
.measured:
    inc     r15d                            ; the next variant (eight: 4f3's, 7c's and 8c's)
    cmp     r15d, 8
    jb      .message
.done:
    mov     rax, r12
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_compress_chain: rbx = a configuration whose Certificate message - and, with a credential,
;   the credential's right after it, (7c) with responses their stapled twins, and (8c) with an SCT
;   list the SCT twins of the four - ha_tls_config_chain just built, rdi = the caller's buffer right
;   after them, with ha_tls_compress_room's octets of room there -> .compressed and
;   .compressed_lengths filled. For each variant made (slot / 3: 0 the Certificate message's slots
;   0-2, 1 the credential's 3-5, 2 and 3 their stapled twins' 6-8 and 9-11, 4 to 7 the SCT twins'
;   12-23 - ha_tls_config_variant's places) and each algorithm .compression
;   enables (slot mod 3: zlib, brotli, zstd), a
;   CompressedCertificate (RFC 8879 4: type 25 and its uint24 length, the algorithm,
;   uncompressed_length - the body's octets - and compressed_certificate_message, the body
;   compressed) is built at the cursor and kept when it is smaller than the message it stands
;   for; one that is not is dropped (its slot's length 0, its octets reused by the next). Each
;   encoder is given its bound's octets: it cannot answer -2 (one that did would be dropped like
;   a message that gained nothing - the plain Certificate then goes, as without compression).
;   Without .compression, or without a chain (a client without a key), everything 0. The
;   encoders' stack: about 85 KiB (zstd's: tests/native/stack.c measures 87,200 octets).
;   Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_compress_chain:function hidden (ha_tls_compress_chain.end - ha_tls_compress_chain)
align 16
ha_tls_compress_chain:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    xor     eax, eax
    mov     [rbx + httpasm_tls13_server_config.compressed], rax
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths], rax       ; (twenty-four
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + 8], rax   ; uint32s - 8c's
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + 16], rax  ; twins among them:
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + 24], rax  ; none made yet)
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + 32], rax
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + 40], rax
%assign k 48
%rep 6
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + k], rax
%assign k k + 8
%endrep
    times -(HTTPASM_TLS_COMPRESSED_MESSAGES != 24) db 0   ; (the twelve stores cover them)
    cmp     dword [rbx + httpasm_tls13_server_config.compression], 0
    je      .done
    cmp     qword [rbx + httpasm_tls13_server_config.certificate], 0
    je      .done                           ; no chain (a client without a key): nothing to send
    mov     [rbx + httpasm_tls13_server_config.compressed], rdi
    mov     r12, rdi                        ; the cursor
    xor     r13d, r13d                      ; the slot: variant x 3 + algorithm - 1
.slot:
    ; the message the slot stands for - variant slot / 3, at the place ha_tls_config_variant
    ; gives (a variant not made: its three slots stay 0)
    mov     eax, r13d
    xor     edx, edx
    mov     ecx, 3
    div     ecx                             ; eax = the variant, edx = the algorithm - 1
    lea     ebp, [rdx + 1]                  ; the algorithm's code point (1 zlib, 2 brotli, 3 zstd)
    mov     rdi, rbx                        ; (the helper takes the configuration in rdi)
    call    ha_tls_config_variant           ; -> rax = its offset, rdx = its octets (0: not made)
    test    rdx, rdx
    jz      .next
    mov     r14, [rbx + httpasm_tls13_server_config.certificate]
    add     r14, rax
    mov     r15, rdx
    bt      dword [rbx + httpasm_tls13_server_config.compression], ebp
    jnc     .next                           ; not enabled
    ; the body compressed after the head's room, with the encoder's bound as its capacity
    lea     rdi, [r15 - 4]
    call    .bound
    mov     rsi, rax
    lea     rdi, [r12 + HTTPASM_TLS_COMPRESSED_HEAD]
    lea     rdx, [r14 + 4]
    lea     rcx, [r15 - 4]
    call    .encode
    test    rax, rax
    js      .next                           ; (never: its bound's room)
    lea     rcx, [rax + HTTPASM_TLS_COMPRESSED_HEAD]
    cmp     rcx, r15
    jae     .next                           ; not smaller: the message goes as it is
    ; the head: type, the body's uint24 length, the algorithm, uncompressed_length (the
    ; Certificate's body), compressed_certificate_message's uint24 length (the data: 1 octet at
    ; least - an encoder writes a header of its own)
    lea     edx, [rcx - 4]
    CM_U24  r12 + 1
    mov     byte [r12], HTTPASM_TLS_COMPRESSED_CERTIFICATE
    mov     edx, ebp
    shl     edx, 8                          ; big-endian: 00, then the code point
    mov     [r12 + 4], dx
    lea     edx, [r15 - 4]
    CM_U24  r12 + 6
    mov     edx, eax
    CM_U24  r12 + 9
    mov     [rbx + httpasm_tls13_server_config.compressed_lengths + r13 * 4], ecx
    add     r12, rcx
.next:
    inc     r13d
    cmp     r13d, HTTPASM_TLS_COMPRESSED_MESSAGES
    jb      .slot
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .bound: ebp = an algorithm, rdi = octets of input -> rax = its encoder's bound (a tail jump into
; the leaf, whose ret returns to .bound's caller). Clobbers rax, rcx, rdx.
.bound:
    cmp     ebp, 2
    jb      httpasm_zlib_compress_bound
    je      httpasm_brotli_compress_bound
    jmp     httpasm_zstd_compress_bound

; .encode: ebp = an algorithm, rdi = out, rsi = capacity, rdx = in, rcx = length -> rax = its
; encoder's answer. Called from the body (rsp then 8 below 16-aligned: realigned for the
; encoder). Clobbers the caller-saved registers.
.encode:
    sub     rsp, 8
    cmp     ebp, 2
    jb      .zlib
    je      .brotli
    call    httpasm_zstd_compress
    jmp     .encoded
.zlib:
    call    httpasm_zlib_compress
    jmp     .encoded
.brotli:
    call    httpasm_brotli_compress
.encoded:
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_compress_offer: rdi = where an extension goes, esi = HTTPASM_TLS_COMPRESS_* (one bit at
;   least) -> rax = past it: compress_certificate (27) with CertificateCompressionAlgorithms
;   algorithms<2..2^8-2> (RFC 8879 3) listing the bits' algorithms in our order - zstd, brotli,
;   zlib - TE_COMPRESS_OFFER_MAX octets at most. The order is a preference no sender must follow (4
;   only requires one listed); ours names the decoders we would rather run first. A leaf:
;   clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_tls_compress_offer:function hidden (ha_tls_compress_offer.end - ha_tls_compress_offer)
align 16
ha_tls_compress_offer:
    mov     word [rdi], 0x1B00              ; 00 1b: compress_certificate
    lea     rax, [rdi + 5]                  ; the algorithms' place (after its lengths)
    mov     ecx, 3                          ; zstd (3) first, then brotli (2), then zlib (1)
.algorithm:
    bt      esi, ecx
    jnc     .next
    mov     byte [rax], 0
    mov     [rax + 1], cl                   ; (big-endian: 00, the code point)
    add     rax, 2
.next:
    dec     ecx
    jnz     .algorithm
    mov     rcx, rax
    sub     rcx, rdi
    sub     ecx, 5                          ; the list's octets
    mov     [rdi + 4], cl
    inc     ecx                             ; extension_data: the list and its length octet
    xchg    cl, ch
    mov     [rdi + 2], cx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_compress_listed: rsi = a compress_certificate extension's data, which the reader checked
;   (xc_compression: a uint8 length filling it, even, 2 at least) -> eax = HTTPASM_TLS_COMPRESS_*
;   of the algorithms it lists that we know (1 to 3); others - a later document's, or GREASE -
;   passed over (3 defines no reaction to an unknown one: it is simply not one to send in). A
;   leaf: clobbers rax, rcx, rdx, rsi.
; -----------------------------------------------------------------------------
global ha_tls_compress_listed:function hidden (ha_tls_compress_listed.end - ha_tls_compress_listed)
align 16
ha_tls_compress_listed:
    movzx   ecx, byte [rsi]
    inc     rsi
    xor     eax, eax
.next:
    test    ecx, ecx
    jz      .done
    cmp     byte [rsi], 0
    jne     .skip                           ; 256 and up: none we know
    movzx   edx, byte [rsi + 1]
    dec     edx
    cmp     edx, 2
    ja      .skip                           ; 0, or past zstd (3)
    inc     edx
    bts     eax, edx
.skip:
    add     rsi, 2
    sub     ecx, 2
    jmp     .next
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_compress_choose: rbx = a connection about to send its Certificate for an empty
;   certificate_request_context (TF_OWN_DC: the credential's message, 4f3; .staple's TS_OWN: the
;   stapled twin, 7c - variant 2 or 3; .staple's TS_CT_OWN: the SCT twin, 8c - variant + 4) -> rsi = the
;   CompressedCertificate to send in its place and rdx = its octets; or rdx = 0: the Certificate
;   goes as it is (the peer listed nothing we made, or we made nothing). The choice: among the
;   algorithms the peer listed (.peer_compress) and the configuration enables, the smallest
;   message init kept (ties to zstd, then brotli: our offer's order) - the point of compression
;   is the octets. .compress_sent records it (0: uncompressed). A leaf: clobbers rax, rcx, rdx,
;   rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_tls_compress_choose:function hidden (ha_tls_compress_choose.end - ha_tls_compress_choose)
align 16
ha_tls_compress_choose:
    mov     r8, [rbx + httpasm_tls13_connection.config]
    movzx   r9d, byte [rbx + httpasm_tls13_connection.peer_compress]
    and     r9d, [r8 + httpasm_tls13_server_config.compression]   ; listed by the peer, enabled here
    xor     edx, edx                        ; the best one's octets (0: none yet)
    xor     r10d, r10d                      ; its algorithm
    xor     r11d, r11d                      ; the variant's first slot
    test    dword [rbx + httpasm_tls13_connection.flags], TF_OWN_DC
    jz      .stapled
    mov     r11d, 3
.stapled:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_OWN
    jz      .sct
    add     r11d, 6                         ; (7c) the stapled twin's slots: variant + 2
.sct:
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_OWN
    jz      .first
    add     r11d, 12                        ; (8c) the SCT twin's slots: variant + 4
.first:
    mov     ecx, 3                          ; zstd, brotli, zlib: a tie keeps the earlier
.candidate:
    bt      r9d, ecx
    jnc     .next
    lea     eax, [r11 + rcx - 1]            ; its slot
    mov     eax, [r8 + httpasm_tls13_server_config.compressed_lengths + rax * 4]
    test    eax, eax
    jz      .next                           ; not made: not smaller than the message
    test    edx, edx
    jz      .take
    cmp     eax, edx
    jae     .next
.take:
    mov     edx, eax
    mov     r10d, ecx
.next:
    dec     ecx
    jnz     .candidate
    mov     [rbx + httpasm_tls13_connection.compress_sent], r10b
    test    edx, edx
    jz      .done
    ; its place: the first message, then each earlier slot's octets (dropped ones are 0)
    mov     rsi, [r8 + httpasm_tls13_server_config.compressed]
    lea     eax, [r11 + r10 - 1]            ; its slot
    xor     ecx, ecx
.offset:
    cmp     ecx, eax
    jae     .done
    mov     r9d, [r8 + httpasm_tls13_server_config.compressed_lengths + rcx * 4]
    add     rsi, r9
    inc     ecx
    jmp     .offset
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_compress_take: rbx = a connection that listed .compression in its compress_certificate
;   (its caller's state took a CompressedCertificate where a Certificate may come), rsi = the
;   message (header and body), rdx = its octets -> rax = the Certificate body's octets, decoded
;   at .peer (the peer-chain span), or minus an alert: decode_error for a body that does not read
;   (algorithm, uncompressed_length, compressed_certificate_message<1..2^24-1> and nothing after);
;   illegal_parameter for an algorithm we did not list (RFC 8879 4's MUST: the sender's);
;   bad_certificate for an uncompressed_length a Certificate message could not have here (its
;   4-octet header and body past the reassembly span: 5's same limit as without compression,
;   checked before any decoding - a message that cannot be decompressed within it, 4-7's alert,
;   as OpenSSL answers and tlsfuzzer expects: M2 step 6d; illegal_parameter before), and for a
;   stream that does not decode in its algorithm, would write past uncompressed_length octets
;   (the decoder's -2: nothing is written past them), or ends short of them (4's MUSTs);
;   internal_error without the span (never: a Certificate comes only where one was asked for,
;   and asking keeps the span). The span's chain is given up first (TF_PEER_CHAIN cleared: its
;   octets are about to be overwritten, and a failed message must not leave a chain whose
;   lengths no longer describe it). .compress_received records the algorithm. The transcript is
;   the caller's (it hashes the message as it came). Calls a decoder (Brotli's: about 60 KiB of
;   stack). Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_compress_take:function hidden (ha_tls_compress_take.end - ha_tls_compress_take)
align 16
ha_tls_compress_take:
    push    r12
    push    r13
    push    r14                             ; (three pushes: rsp 16-aligned at the call)
    ; the body: algorithm (2), uncompressed_length (3), the data's uint24 length (3), the data
    lea     rax, [rdx - 4]
    cmp     rax, 2 + 3 + 3 + 1
    jb      .decode                         ; (one octet of data at least: <1..2^24-1>)
    CM_LOAD24 ecx, rsi + 4 + 2 + 3, r8      ; the data's length
    test    ecx, ecx
    jz      .decode
    lea     r8, [rcx + 2 + 3 + 3]
    cmp     r8, rax
    jne     .decode                         ; past the message, or octets after the data
    mov     r13, rcx                        ; the data's octets
    lea     r14, [rsi + 4 + 2 + 3 + 3]      ; the data
    ; the algorithm: one we listed
    movzx   eax, word [rsi + 4]
    xchg    al, ah
    dec     eax
    cmp     eax, 2
    ja      .illegal                        ; 0, or past zstd: none we know, none we listed
    inc     eax
    mov     r9, [rbx + httpasm_tls13_connection.config]
    bt      dword [r9 + httpasm_tls13_server_config.compression], eax
    jnc     .illegal
    mov     r12d, eax                       ; the algorithm
    ; uncompressed_length: within the limit a Certificate message has here - past it, a message
    ; that cannot be decompressed (RFC 8879 4-7: bad_certificate, OpenSSL's answer too; the
    ; limit itself is 5-5's, the one an uncompressed Certificate meets)
    CM_LOAD24 ecx, rsi + 4 + 2, r8
    lea     rax, [rcx + 4]
    cmp     rax, [rbx + httpasm_tls13_connection.message_capacity]
    ja      .bad
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    test    rdi, rdi
    jz      .internal
    cmp     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    ja      .internal                       ; (never: both spans are max_message)
    ; the span's chain given up: its octets are about to be the decoded body
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_PEER_CHAIN
    xor     eax, eax
    mov     [rbx + httpasm_tls13_connection.peer_length], rax
    mov     [rbx + httpasm_tls13_connection.peer_count], eax
    ; decode(out = the span, capacity = uncompressed_length exactly, in = the data, its octets):
    ; the decoders write nothing past capacity (-2 instead), so the announced length bounds the
    ; output whatever the stream says
    mov     rsi, rcx
    mov     rdx, r14
    mov     r14, rcx                        ; (uncompressed_length, kept over the call)
    mov     rcx, r13
    cmp     r12d, 2
    jb      .zlib
    je      .brotli
    call    httpasm_zstd_decompress
    jmp     .decoded
.zlib:
    call    httpasm_zlib_decompress
    jmp     .decoded
.brotli:
    call    httpasm_brotli_decompress
.decoded:
    cmp     rax, r14
    jne     .bad                            ; refused (-1, -2, -3) or short of the length announced
    mov     [rbx + httpasm_tls13_connection.compress_received], r12b
    jmp     .done
.decode:
    mov     rax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .done
.illegal:
    mov     rax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
    jmp     .done
.bad:
    mov     rax, -HTTPASM_TLS_ALERT_BAD_CERTIFICATE
    jmp     .done
.internal:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_tls13_compression(const httpasm_tls13_connection *c, uint32_t *sent,
;                                    uint32_t *received)
;   Certificate compression (4g, RFC 8879) as it went on a connection: *sent = the
;   CertificateCompressionAlgorithm our last Certificate went in (0: none sent, or sent as it
;   is), *received = the peer's last one's (0: none came, or it came as it is); either pointer
;   may be NULL. Returns HTTPASM_TLS_COMPRESS_* of the peer's compress_certificate - what it can
;   take: a server's, the ClientHello's; a client's, the last CertificateRequest's (0: none, or
;   none we know). A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls13_compression:function (httpasm_tls13_compression.end - httpasm_tls13_compression)
align 16
httpasm_tls13_compression:
    test    rsi, rsi
    jz      .received
    movzx   ecx, byte [rdi + httpasm_tls13_connection.compress_sent]
    mov     [rsi], ecx
.received:
    test    rdx, rdx
    jz      .offered
    movzx   ecx, byte [rdi + httpasm_tls13_connection.compress_received]
    mov     [rdx], ecx
.offered:
    movzx   eax, byte [rdi + httpasm_tls13_connection.peer_compress]
    ret
.end:
