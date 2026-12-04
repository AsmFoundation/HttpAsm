; =============================================================================
; tls/record12.asm - TLS 1.2's record layer under its AEAD suites (M3 step 9a; RFC 5246 6.2.3.3,
; RFC 5288 3, RFC 7905 2): a record key made from the key block's write key and IV, and one
; record sealed or opened under it, the framing bound of a TLS 1.2 record, and the six cipher
; suites the engine speaks (docs/DESIGN.md M3 step 9) - ECDHE with each of TLS 1.3's AEADs, one
; suite per certificate kind:
;
;   suite    name                                           key  IV (fixed)  explicit nonce  PRF
;   0xC02B   TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256        16   4 (salt)    8               SHA-256
;   0xC02F   TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256          16   4           8               SHA-256
;   0xC02C   TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384        32   4           8               SHA-384
;   0xC030   TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384          32   4           8               SHA-384
;   0xCCA9   TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256  32   12          0               SHA-256
;   0xCCA8   TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256    32   12          0               SHA-256
;
; A record: the header (its real content type - TLS 1.2 has no inner type - 0x0303 and the
; fragment's length), then under AES-GCM the 8-octet explicit nonce (RFC 5288 3: ours is the
; sequence number, big-endian, so a key never repeats one), the ciphertext and the 16-octet tag.
; The nonce: AES-GCM's 4-octet salt (the key block's write IV) then the explicit part; ChaCha20-
; Poly1305's 12-octet IV xored with the sequence number, as TLS 1.3's (RFC 7905 2). The AEAD's
; additional data (RFC 5246 6.2.3.3): the sequence number (8 octets), the type, the version (the
; record's two octets) and the plaintext's length - 13 octets.
;
; The key is TLS 1.3's structure (httpasm_tls13_record_key): .suite the TLS 1.2 suite, .iv the
; salt (its other 8 octets zero) or the 12-octet IV, .limit the plaintext's octets at most (2^14,
; RFC 5246 6.2.1; lower for a peer's record_size_limit: RFC 8449 4's TLS 1.2 count is the
; plaintext's), .sequence the next record's number. TLS 1.2 cannot rekey without renegotiation,
; which the engine refuses: a key's last record is its last (AES-GCM's 2^24.5 of RFC 9325 4.4,
; ChaCha20-Poly1305's sequence number before it wraps), and the connection must end there.
;
; Constant time: the AEADs are (crypto/gcm.asm, crypto/chacha20_poly1305.asm); the nonce and the
; additional data are public (the sequence number, the header's octets, lengths). Only lengths
; steer the code.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_aes_gcm_init
extern httpasm_aes_gcm_seal
extern httpasm_aes_gcm_open
extern httpasm_chacha20_poly1305_seal
extern httpasm_chacha20_poly1305_open

RL_AAD          equ 13                      ; the additional data's octets (6.2.3.3)

section .text

; -----------------------------------------------------------------------------
; ha_tls12_suite: esi = a cipher suite -> eax = its write key's octets (16 or 32), edx = its fixed
;   IV's (4: AES-GCM's salt; 12: ChaCha20-Poly1305's IV), ecx = the explicit nonce each record
;   carries (8 under AES-GCM, 0 under ChaCha20-Poly1305); eax = 0 for any other suite (a TLS 1.3
;   suite's code among them: its records are tls/record.asm's). The one table of the six suites'
;   shapes: tls/schedule12.asm's key block is cut by it too. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_tls12_suite:function hidden (ha_tls12_suite.end - ha_tls12_suite)
align 16
ha_tls12_suite:
    mov     eax, 16
    mov     edx, 4
    mov     ecx, HTTPASM_TLS12_EXPLICIT_NONCE
    cmp     esi, HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256
    je      .known
    cmp     esi, HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256
    je      .known
    mov     eax, 32
    cmp     esi, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .known
    cmp     esi, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .known
    mov     edx, 12
    xor     ecx, ecx
    cmp     esi, HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    je      .known
    cmp     esi, HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    je      .known
    xor     eax, eax                        ; not one of the six
.known:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls12_record_length(const uint8_t *in, size_t length)
;   The TLS 1.2 record at the start of in[0..length): its whole length (the 5-octet header and the
;   fragment its header announces) when all of it is there; 0 when more octets are needed; or
;   -HTTPASM_TLS_ALERT_RECORD_OVERFLOW for a fragment over 2^14 + 2048 octets, every type's bound
;   once records are protected (RFC 5246 6.2.3: "The length MUST NOT exceed 2^14 + 2048"; what
;   the AEAD then opens is held to 2^14 by httpasm_tls12_open). Plaintext records are bound
;   tighter (6.2.1: 2^14) - httpasm_tls_record_length's rule for a handshake or alert record,
;   which the engine applies before keys. Neither the type nor the version is judged here. A
;   leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls12_record_length:function (httpasm_tls12_record_length.end - httpasm_tls12_record_length)
align 16
httpasm_tls12_record_length:
    xor     eax, eax
    cmp     rsi, HTTPASM_TLS_RECORD_HEADER
    jb      .out                            ; the header is not all here
    movzx   ecx, word [rdi + 3]
    xchg    cl, ch                          ; the fragment's length, big-endian
    cmp     ecx, HTTPASM_TLS12_CIPHERTEXT_MAX
    ja      .overflow
    add     ecx, HTTPASM_TLS_RECORD_HEADER
    cmp     rsi, rcx
    jb      .out                            ; the fragment is not all here: 0
    mov     eax, ecx
.out:
    ret
.overflow:
    mov     rax, -HTTPASM_TLS_ALERT_RECORD_OVERFLOW
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls12_record_key_init(httpasm_tls13_record_key *key, int suite,
;                                   const uint8_t *write_key, const uint8_t *write_iv)
;   A TLS 1.2 record key under `suite` (one of the six above) from the key block's parts (RFC 5246
;   6.3): its write key (16 or 32 octets: the suite's) made ready for the AEAD, its fixed IV (4
;   or 12 octets) in .iv, the sequence number 0, the limit 2^14 octets of plaintext (6.2.1;
;   lowered for a peer's record_size_limit by setting key->limit). Returns 0, or -1 for any other
;   suite (the key then all zeros: its octets name no suite, and seal and open refuse it). The
;   key's octets are a secret: wipe it when done. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls12_record_key_init:function (httpasm_tls12_record_key_init.end - httpasm_tls12_record_key_init)
align 16
httpasm_tls12_record_key_init:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (four pushes + 8: rsp 16-aligned at the call)
    mov     rbx, rdi                        ; the key
    mov     r12d, esi                       ; the suite
    mov     r13, rdx                        ; the write key
    mov     r14, rcx                        ; the write IV
    xor     eax, eax                        ; all zeros first: a refused key is left so
    mov     ecx, httpasm_tls13_record_key_size / 8
    rep     stosq
    mov     esi, r12d
    call    ha_tls12_suite
    test    eax, eax
    jz      .bad
    mov     [rbx + httpasm_tls13_record_key.suite], r12d
    mov     dword [rbx + httpasm_tls13_record_key.limit], HTTPASM_TLS_PLAINTEXT_MAX
    ; the fixed IV: AES-GCM's 4-octet salt (the rest of .iv stays zero), ChaCha20-Poly1305's 12
    lea     rdi, [rbx + httpasm_tls13_record_key.iv]
    mov     rsi, r14
    mov     ecx, edx
    rep     movsb
    lea     rdi, [rbx + httpasm_tls13_record_key.aead]
    cmp     edx, 12
    je      .chacha
    mov     rsi, r13
    mov     edx, eax                        ; (16 or 32 octets: init takes both)
    call    httpasm_aes_gcm_init
    jmp     .made
.chacha:
    mov     rsi, r13                        ; ChaCha20-Poly1305 keeps the raw key
    mov     ecx, 32
    rep     movsb
.made:
    xor     eax, eax
.done:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.bad:
    mov     eax, -1
    jmp     .done
.end:

; RL_NONCE key, frame, explicit: the record's nonce at [rsp + frame] (12 octets) - AES-GCM's
; salt (the key's first 4 IV octets) then the 8 explicit octets at `explicit` (an address); or,
; `explicit` 0, ChaCha20-Poly1305's IV xored with the key's sequence number, big-endian in its
; last 8 octets (RFC 7905 2). Clobbers rax.
%macro RL_NONCE_GCM 3
    mov     eax, [%1 + httpasm_tls13_record_key.iv]
    mov     [rsp + %2], eax
    mov     rax, [%3]
    mov     [rsp + %2 + 4], rax
%endmacro
%macro RL_NONCE_CHACHA 2
    mov     eax, [%1 + httpasm_tls13_record_key.iv]
    mov     [rsp + %2], eax
    mov     rax, [%1 + httpasm_tls13_record_key.sequence]
    bswap   rax
    xor     rax, [%1 + httpasm_tls13_record_key.iv + 4]
    mov     [rsp + %2 + 4], rax
%endmacro

; RL_AAD_PUT key, frame, header, length: the additional data at [rsp + frame] (13 octets): the
; key's sequence number (big-endian), the type and version from the record header at `header`
; (a register), the plaintext's length from `length` (a 32-bit register, below 2^16). Clobbers
; rax.
%macro RL_AAD_PUT 4
    mov     rax, [%1 + httpasm_tls13_record_key.sequence]
    bswap   rax
    mov     [rsp + %2], rax
    mov     eax, [%3]                       ; type, version (and the length's first octet: rewritten)
    mov     [rsp + %2 + 8], eax
    mov     eax, %4
    xchg    al, ah
    mov     [rsp + %2 + 11], ax
%endmacro

; -----------------------------------------------------------------------------
; int64_t httpasm_tls12_seal(httpasm_tls13_record_key *key, int content_type,
;                            const uint8_t *content, size_t length, uint8_t *out,
;                            size_t capacity)
;   One TLS 1.2 record (RFC 5246 6.2.3.3) into out[0..capacity): the header (content_type, 0x0303,
;   the fragment's length), under AES-GCM the explicit nonce (the key's sequence number,
;   big-endian: RFC 5288 3 leaves its choice to the sender, and a counter never repeats under one
;   key), the content sealed and its tag; the sequence number then advances. content may lie
;   where the record carries it - out + 5, plus 8 under AES-GCM (built in place) - or must not
;   overlap out. Returns the record's length (5 + the explicit nonce + length + 16); -1 (nothing
;   written) for content_type 0 or over 255, content over key->limit or 2^14 octets, a record over
;   capacity, or a key no suite made; -2 when the key has sealed every record its AEAD may (AES-
;   GCM's floor(2^24.5), RFC 9325 4.4; ChaCha20-Poly1305's sequence numbers): TLS 1.2 cannot
;   rekey, so the connection must end. Clobbers the caller-saved registers.
;   Frame: the AEAD call's stack arguments at TS_ARGS, the nonce at TS_NONCE, the additional data
;   at TS_AAD; six pushes + TS_FRAME keep rsp 16-aligned.
; -----------------------------------------------------------------------------
TS_ARGS         equ 0
TS_NONCE        equ 16
TS_AAD          equ 32
TS_FRAME        equ 56

global httpasm_tls12_seal:function (httpasm_tls12_seal.end - httpasm_tls12_seal)
align 16
httpasm_tls12_seal:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, TS_FRAME
    mov     rbx, rdi                        ; the key
    mov     ebp, esi                        ; the content type
    mov     r12, rdx                        ; the content
    mov     r13, rcx                        ; its length
    mov     r15, r8                         ; out
    test    ebp, ebp
    jz      .bad                            ; no TLS 1.2 type is 0
    cmp     ebp, 255
    ja      .bad
    cmp     r13, HTTPASM_TLS_PLAINTEXT_MAX
    ja      .bad                            ; (6.2.1, whatever a caller set the limit to)
    mov     eax, [rbx + httpasm_tls13_record_key.limit]
    cmp     r13, rax
    ja      .bad
    mov     esi, [rbx + httpasm_tls13_record_key.suite]
    call    ha_tls12_suite                  ; -> ecx = the explicit nonce's octets
    test    eax, eax
    jz      .bad                            ; a key no TLS 1.2 suite made
    mov     r14d, ecx
    lea     rax, [r13 + r14 + HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS_TAG]
    cmp     rax, r9
    ja      .bad                            ; the record does not fit
    ; the key's last record: AES-GCM's floor(2^24.5) (RFC 9325 4.4), or ChaCha20-Poly1305's
    ; sequence number before it wraps (6.1: "Sequence numbers do not wrap")
    mov     rax, [rbx + httpasm_tls13_record_key.sequence]
    mov     ecx, HTTPASM_TLS_GCM_RECORDS
    test    r14d, r14d
    jnz     .limit
    mov     rcx, -1
.limit:
    cmp     rax, rcx
    jae     .exhausted
    ; the header: the type, 0x0303, the fragment's length
    mov     [r15], bpl
    mov     word [r15 + 1], 0x0303
    lea     eax, [r13d + r14d + HTTPASM_TLS_TAG]
    xchg    al, ah
    mov     [r15 + 3], ax
    ; AES-GCM's explicit nonce: the sequence number, big-endian
    test    r14d, r14d
    jz      .content
    mov     rax, [rbx + httpasm_tls13_record_key.sequence]
    bswap   rax
    mov     [r15 + HTTPASM_TLS_RECORD_HEADER], rax
.content:
    ; the content where the record carries it, unless it is there already
    lea     rdi, [r15 + r14 + HTTPASM_TLS_RECORD_HEADER]
    cmp     rdi, r12
    je      .placed
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
.placed:
    RL_AAD_PUT rbx, TS_AAD, r15, r13d
    ; seal(key, nonce, aad, 13, in = out = the content's place, length, tag after it)
    lea     rax, [r15 + r14 + HTTPASM_TLS_RECORD_HEADER]
    lea     rdx, [rax + r13]
    mov     [rsp + TS_ARGS], rax            ; out
    mov     [rsp + TS_ARGS + 8], rdx        ; tag
    lea     rdi, [rbx + httpasm_tls13_record_key.aead]
    lea     rsi, [rsp + TS_NONCE]
    lea     rdx, [rsp + TS_AAD]
    mov     ecx, RL_AAD
    mov     r8, rax
    mov     r9, r13
    test    r14d, r14d
    jz      .chacha
    RL_NONCE_GCM rbx, TS_NONCE, r15 + HTTPASM_TLS_RECORD_HEADER
    call    httpasm_aes_gcm_seal            ; (0: the lengths are far below its limits)
    jmp     .sealed
.chacha:
    RL_NONCE_CHACHA rbx, TS_NONCE
    call    httpasm_chacha20_poly1305_seal
.sealed:
    inc     qword [rbx + httpasm_tls13_record_key.sequence]
    lea     rax, [r13 + r14 + HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS_TAG]
.done:
    add     rsp, TS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.bad:
    mov     rax, -1
    jmp     .done
.exhausted:
    mov     rax, -2
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls12_open(httpasm_tls13_record_key *key, uint8_t *record, size_t length,
;                            uint8_t **content)
;   Opens one TLS 1.2 record, record[0..length) as httpasm_tls12_record_length framed it, in place:
;   on success the plaintext lies at *content (record + 5, plus the explicit nonce's 8 octets
;   under AES-GCM), its type the header's (record[0], which the additional data covered), and the
;   sequence number advances. Returns the plaintext's length; or minus the alert the connection
;   must end with: -HTTPASM_TLS_ALERT_DECODE_ERROR when length is under 5 or the header's length
;   is not length - 5; -HTTPASM_TLS_ALERT_RECORD_OVERFLOW for a fragment over 2^14 + 2048 (RFC
;   5246 6.2.3) or a plaintext over key->limit (2^14, 6.2.1, or this side's record_size_limit);
;   -HTTPASM_TLS_ALERT_BAD_RECORD_MAC when the fragment cannot hold the explicit nonce and a tag,
;   or the tag does not verify (the ciphertext's place then zeros: no unauthenticated plaintext is
;   left); -HTTPASM_TLS_ALERT_INTERNAL_ERROR for a key no suite made or a sequence number that
;   would wrap (6.1). The type and the version are not judged here (the engine knows which it
;   takes); the version's two octets are the record's in the additional data, as 6.2.3.3 has it.
;   *content is written on success only. Clobbers the caller-saved registers.
;   Frame: as httpasm_tls12_seal's.
; -----------------------------------------------------------------------------
global httpasm_tls12_open:function (httpasm_tls12_open.end - httpasm_tls12_open)
align 16
httpasm_tls12_open:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, TS_FRAME
    mov     rbx, rdi                        ; the key
    mov     r12, rsi                        ; the record
    mov     r15, rcx                        ; where the plaintext's address goes
    mov     rax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    cmp     rdx, HTTPASM_TLS_RECORD_HEADER
    jb      .done                           ; not even a header
    movzx   eax, word [r12 + 3]
    rol     ax, 8                           ; the fragment's length, big-endian
    mov     r13d, eax
    lea     rcx, [r13 + HTTPASM_TLS_RECORD_HEADER]
    mov     rax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    cmp     rcx, rdx
    jne     .done                           ; framed otherwise than its header says
    mov     rax, -HTTPASM_TLS_ALERT_RECORD_OVERFLOW
    cmp     r13d, HTTPASM_TLS12_CIPHERTEXT_MAX
    ja      .done                           ; (6.2.3)
    mov     esi, [rbx + httpasm_tls13_record_key.suite]
    call    ha_tls12_suite                  ; -> ecx = the explicit nonce's octets
    mov     r14d, ecx
    mov     ecx, eax
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    ecx, ecx
    jz      .done                           ; a key no TLS 1.2 suite made
    mov     rax, -HTTPASM_TLS_ALERT_BAD_RECORD_MAC
    lea     ecx, [r14d + HTTPASM_TLS_TAG]
    cmp     r13d, ecx
    jb      .done                           ; no room for the nonce and tag: it cannot verify
    mov     ebp, r13d
    sub     ebp, ecx                        ; the plaintext's octets
    mov     rax, -HTTPASM_TLS_ALERT_RECORD_OVERFLOW
    cmp     ebp, [rbx + httpasm_tls13_record_key.limit]
    ja      .done                           ; over this side's limit (6.2.1, RFC 8449 4)
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    cmp     qword [rbx + httpasm_tls13_record_key.sequence], -1
    je      .done                           ; the sequence number would wrap (6.1)
    RL_AAD_PUT rbx, TS_AAD, r12, ebp
    ; open(key, nonce, aad, 13, in = the ciphertext, length, tag, out = in)
    lea     r8, [r12 + r14 + HTTPASM_TLS_RECORD_HEADER]
    lea     rax, [r8 + rbp]
    mov     [rsp + TS_ARGS], rax            ; tag
    mov     [rsp + TS_ARGS + 8], r8         ; out
    lea     rdi, [rbx + httpasm_tls13_record_key.aead]
    lea     rsi, [rsp + TS_NONCE]
    lea     rdx, [rsp + TS_AAD]
    mov     ecx, RL_AAD
    mov     r9, rbp
    test    r14d, r14d
    jz      .chacha
    RL_NONCE_GCM rbx, TS_NONCE, r12 + HTTPASM_TLS_RECORD_HEADER
    call    httpasm_aes_gcm_open
    jmp     .opened
.chacha:
    RL_NONCE_CHACHA rbx, TS_NONCE
    call    httpasm_chacha20_poly1305_open
.opened:
    mov     ecx, eax
    mov     rax, -HTTPASM_TLS_ALERT_BAD_RECORD_MAC
    test    ecx, ecx
    jnz     .done
    inc     qword [rbx + httpasm_tls13_record_key.sequence]
    lea     rax, [r12 + r14 + HTTPASM_TLS_RECORD_HEADER]
    mov     [r15], rax                      ; the plaintext's place
    mov     eax, ebp                        ; its octets
.done:
    add     rsp, TS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:
