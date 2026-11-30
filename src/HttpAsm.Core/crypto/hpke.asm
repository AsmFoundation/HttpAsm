; =============================================================================
; crypto/hpke.asm - Hybrid Public Key Encryption (RFC 9180; M2 step 4f4): a sender encrypts to a
; recipient's public key - an encapsulated key (enc) and a context out of one setup, messages
; sealed under the context's AEAD with nonces of a running sequence, secrets exported from it - and
; the recipient sets up the same context from enc and its private key. ECH (RFC 9849, 4f5) is its
; TLS user: a client's ClientHelloInner sealed to a server's ECHConfig key.
;
; The suites (RFC 9180 7):
;   KEMs   DHKEM(P-256, HKDF-SHA256) 0x0010, DHKEM(P-384, HKDF-SHA384) 0x0011, DHKEM(P-521,
;          HKDF-SHA512) 0x0012, DHKEM(X25519, HKDF-SHA256) 0x0020, DHKEM(X448, HKDF-SHA512) 0x0021
;          (crypto/p256.asm .. p521.asm's ECDH and public keys, x25519.asm, x448.asm)
;   KDFs   HKDF-SHA256 0x0001, HKDF-SHA384 0x0002, HKDF-SHA512 0x0003 (crypto/hmac.asm's HMACs)
;   AEADs  AES-128-GCM 0x0001, AES-256-GCM 0x0002 (crypto/gcm.asm), ChaCha20Poly1305 0x0003
;          (crypto/chacha20_poly1305.asm), export-only 0xFFFF
;   Modes  base 0, psk 1, auth 2, auth_psk 3 - every KEM in every mode (7.1.5: DHKEM's AuthEncap).
;
; The structure (RFC 9180 4, 5):
;   LabeledExtract(salt, label, ikm) = HMAC(salt, "HPKE-v1" || suite_id || label || ikm)
;   LabeledExpand(prk, label, info, L) = HKDF-Expand(prk, I2OSP(L, 2) || "HPKE-v1" || suite_id ||
;     label || info, L)
; both streamed through the running HMACs over their parts (hp_extract, hp_expand): info, psk,
; psk_id and an exporter's context have no length limit here but HMAC's own (2^61 octets and
; more), and nothing is copied together. suite_id is "KEM" || I2OSP(kem_id, 2) for the KEM's
; steps (4-11#1), "HPKE" || kem_id || kdf_id || aead_id for the schedule's; the KEM's steps run
; on the KEM's own KDF, the schedule's on the suite's (4.1-7).
;   DeriveKeyPair(ikm): dkp_prk = LabeledExtract("", "dkp_prk", ikm); X25519 and X448: sk =
;     LabeledExpand(dkp_prk, "sk", "", Nsk); the NIST curves: the first candidate =
;     LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), Nsk), its first octet masked (0xFF;
;     P-521's 0x01), that is a valid scalar (1 <= sk < n), counter 0 to 255 (7.1.3).
;   Encap / AuthEncap: the ephemeral pair DeriveKeyPair's (of the caller's ikm, or of Nsk drawn
;     octets: 7.1.3's GenerateKeyPair), dh = DH(skE, pkR) (|| DH(skS, pkR)), enc = pkE,
;     shared_secret = ExtractAndExpand(dh, enc || pkRm (|| pkSm)): LabeledExtract("", "eae_prk",
;     dh), then LabeledExpand(it, "shared_secret", kem_context, Nsecret). Decap / AuthDecap the
;     same from the recipient's side.
;   KeySchedule: psk_id_hash, info_hash (LabeledExtract("", ..)), key_schedule_context = mode ||
;     both, secret = LabeledExtract(shared_secret, "secret", psk), key, base_nonce and
;     exporter_secret = LabeledExpand(secret, "key" / "base_nonce" / "exp", context, ...).
;   Seal / Open: nonce = base_nonce xor I2OSP(seq, 12), seq + 1 after each (Open's: on success
;   only); Export: LabeledExpand(exporter_secret, "sec", exporter_context, L).
;
; Validation (7.1.4): a NIST public key on its curve (the ECDH's own checks: partial public key
; validation, 7.1.4-2#1; a prime-order curve then never gives the point at infinity); an X25519
; or X448 shared secret not all zeros (their -1, 7.1.4-3). PSK inputs as 5.1.2's VerifyPSKInputs
; (both or neither, each mode its own), a PSK of 32 octets at least (5.1.2-3#1: "at least 32
; bytes of entropy": fewer octets cannot hold them); an ikm of Nsk octets at least (7.1.3-1's
; SHOULD, held as a rule here: a shorter one is a caller's mistake HPKE cannot repair). A
; private key out of range (a NIST scalar 0 or n and over; X448's 4q) is refused by the curve's
; own public-key function.
;
; Constant time: every secret (the private keys, the DH outputs, the shared secret, the PRKs and
; the schedule's secrets) goes through the constant-time curves and HMACs. The branches on
; values computed from secrets are on verdicts public by design, each declassified where it is
; taken (the ConstantTime build's check sees no other): DeriveKeyPair's rejection of a NIST
; candidate (RFC 9180's own loop: where it stops says nothing of the key it keeps), a private
; key refused as out of range, a DH refused (an invalid or small-order peer key: the setup fails
; visibly either way), an AEAD tag that does not verify. The state's copies of secrets are wiped
; before each function returns, and a failed setup wipes the context.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_hmac_sha256_init
extern httpasm_hmac_sha256_update
extern httpasm_hmac_sha256_final
extern httpasm_hmac_sha384_init
extern httpasm_hmac_sha384_update
extern httpasm_hmac_sha384_final
extern httpasm_hmac_sha512_init
extern httpasm_hmac_sha512_update
extern httpasm_hmac_sha512_final
extern httpasm_x25519
extern httpasm_x25519_public_key
extern httpasm_x448
extern httpasm_x448_public_key
extern httpasm_p256_public_key
extern httpasm_p256_ecdh
extern httpasm_p384_public_key
extern httpasm_p384_ecdh
extern httpasm_p521_public_key
extern httpasm_p521_ecdh
extern httpasm_aes_gcm_init
extern httpasm_aes_gcm_seal
extern httpasm_aes_gcm_open
extern httpasm_chacha20_poly1305_seal
extern httpasm_chacha20_poly1305_open

section .rodata
hp_version:     db "HPKE-v1"
HP_VERSION      equ $ - hp_version
; HP_LABEL name, "text": a label's octets at name, their count as name_LENGTH (RFC 9180 4, 5.1,
; 5.3, 7.1.3: the labels are ASCII, never terminated)
%macro HP_LABEL 2
%1:             db %2
%1_LENGTH       equ $ - %1
%endmacro
HP_LABEL hp_dkp_prk, "dkp_prk"
HP_LABEL hp_sk, "sk"
HP_LABEL hp_candidate, "candidate"
HP_LABEL hp_eae_prk, "eae_prk"
HP_LABEL hp_shared_secret, "shared_secret"
HP_LABEL hp_psk_id_hash, "psk_id_hash"
HP_LABEL hp_info_hash, "info_hash"
HP_LABEL hp_secret, "secret"
HP_LABEL hp_key, "key"
HP_LABEL hp_base_nonce, "base_nonce"
HP_LABEL hp_exp, "exp"
HP_LABEL hp_sec, "sec"

section .text

; -----------------------------------------------------------------------------
; The state every public function keeps at the bottom of its frame (rbx points at it for the
; routines below): the suite's numbers, the labeled operation's inputs (HO_*), its HMAC and T(i),
; and the setup's values and secrets (HS_*). Wiped whole before each public function returns.
; -----------------------------------------------------------------------------
HP_PART         equ 16                      ; a part: its address, its octets (tls/engine.inc's HA_PART)
HS_KEM          equ 0                       ; the KEM's id (uint32)
HS_KDF          equ 4                       ; the KDF's
HS_AEAD         equ 8                       ; the AEAD's
HS_KEM_HASH     equ 12                      ; HTTPASM_HASH_* of the KEM's own KDF
HS_KDF_HASH     equ 16                      ; of the schedule's KDF
HS_NH           equ 20                      ; the schedule KDF's Nh (32, 48, 64)
HS_NSECRET      equ 24                      ; the KEM's Nsecret (its KDF's Nh)
HS_NSK          equ 28                      ; the KEM's Nsk
HS_NPK          equ 32                      ; its Npk (= Nenc)
HS_NDH          equ 36                      ; its DH output's octets
HS_NK           equ 40                      ; the AEAD's Nk (0: export-only)
HS_MASK         equ 44                      ; DeriveKeyPair's bitmask (NIST: 0xFF, P-521's 0x01; X: 0)
HS_KEM_SUITE    equ 48                      ; "KEM" || kem_id (5 octets)
HS_SUITE        equ 56                      ; "HPKE" || kem_id || kdf_id || aead_id (10 octets)
; the labeled operation
HO_HASH         equ 72                      ; HTTPASM_HASH_* (uint32)
HO_SUITE        equ 80                      ; the suite_id, its octets
HO_SUITE_LENGTH equ 88
HO_LABEL        equ 96                      ; the label, its octets
HO_LABEL_LENGTH equ 104
HO_KEY          equ 112                     ; the HMAC key: Extract's salt, Expand's PRK
HO_KEY_LENGTH   equ 120
HO_COUNT        equ 128                     ; the parts (ikm, info) in HO_PARTS (0 to 3)
HO_OUT          equ 136                     ; the output
HO_L            equ 144                     ; Expand's L
HO_PARTS        equ 160                     ; 3 parts (48)
HO_LENGTH2      equ 208                     ; I2OSP(L, 2); the counter's octet at +8
HO_T            equ 224                     ; T(i) (64)
HO_HMAC         equ 288                     ; the running HMAC (httpasm_hmac_sha512_ctx: the largest)
; the setup's values and secrets
HS_PK_E         equ HO_HMAC + (httpasm_hmac_sha512_ctx_size + 15) / 16 * 16   ; enc = pkE (133 at most)
HS_PK_R         equ HS_PK_E + 144           ; pkRm
HS_PK_S         equ HS_PK_R + 144           ; pkSm
HS_SK           equ HS_PK_S + 144           ; skE (66 at most); seal's and open's out pointer
HS_IKM          equ HS_SK + 80              ; drawn ikm (66 at most)
HS_DH           equ HS_IKM + 80             ; dh || dh2 (132 at most)
HS_SHARED       equ HS_DH + 144             ; shared_secret (64)
HS_PRK          equ HS_SHARED + 64          ; a PRK: dkp_prk, eae_prk (64)
HS_PSK_ID_HASH  equ HS_PRK + 64             ; (64)
HS_INFO_HASH    equ HS_PSK_ID_HASH + 64     ; (64)
HS_KSC          equ HS_INFO_HASH + 64       ; key_schedule_context: mode || both hashes (129 at most)
HS_SECRET       equ HS_KSC + 144            ; the schedule's secret (64)
HS_COUNTER      equ HS_SECRET + 64          ; DeriveKeyPair's counter (one octet)
HS_NONCE        equ HS_COUNTER + 16         ; a message's nonce (12)
HS_SIZE         equ HS_NONCE + 16
HP_FRAME        equ (HS_SIZE + 15) / 16 * 16 + 8   ; (six pushes + this: rsp 16-aligned at calls)
    times -(HP_FRAME > 4032) db 0           ; (one subtraction: within a page's probe distance)
    times -(HS_SIZE % 8 != 0) db 0          ; (HP_LEAVE wipes it in qwords)

; The roles a context is set up for (httpasm_hpke_context.role; 0: none, or wiped).
HP_SENDER       equ HTTPASM_HPKE_SENDER
HP_RECEIVER     equ HTTPASM_HPKE_RECEIVER

; HP_ENTER / HP_LEAVE: a public function's six pushes, its frame (the state at its bottom, rbx),
; and on the way out the state wiped and the registers restored; rax kept.
%macro HP_ENTER 0
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, HP_FRAME
    mov     rbx, rsp
%endmacro
%macro HP_LEAVE 0
    mov     r8, rax
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, HS_SIZE / 8
    rep     stosq
    mov     rax, r8
    add     rsp, HP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; HP_VERDICT: after a call whose eax (0 or -1) was computed from a secret but is public by design
; (the file's header: a key refused, a DH refused), declassified for the ConstantTime build's
; check, then tested (ZF set when 0).
%macro HP_VERDICT 0
    HA_DECLASSIFY rax
    test    eax, eax
%endmacro

; -----------------------------------------------------------------------------
; hp_suite: rbx = the state, edi = kem id, esi = kdf id, edx = aead id -> eax = 0 with the
;   suite's numbers and both suite_ids filled; -1 for an id this library does not have (a kdf
;   and an aead of 0 pass: DeriveKeyPair's call, which uses the KEM's alone). A leaf.
; -----------------------------------------------------------------------------
align 16
hp_suite:
    mov     [rbx + HS_KEM], edi
    mov     [rbx + HS_KDF], esi
    mov     [rbx + HS_AEAD], edx
    cmp     edi, HTTPASM_HPKE_KEM_P256_SHA256
    je      .p256
    cmp     edi, HTTPASM_HPKE_KEM_P384_SHA384
    je      .p384
    cmp     edi, HTTPASM_HPKE_KEM_P521_SHA512
    je      .p521
    cmp     edi, HTTPASM_HPKE_KEM_X25519_SHA256
    je      .x25519
    cmp     edi, HTTPASM_HPKE_KEM_X448_SHA512
    je      .x448
    jmp     .bad
.p256:
    mov     dword [rbx + HS_KEM_HASH], HTTPASM_HASH_SHA256
    mov     dword [rbx + HS_NSECRET], 32
    mov     dword [rbx + HS_NSK], 32
    mov     dword [rbx + HS_NPK], 65
    mov     dword [rbx + HS_NDH], 32
    mov     dword [rbx + HS_MASK], 0xFF
    jmp     .kdf
.p384:
    mov     dword [rbx + HS_KEM_HASH], HTTPASM_HASH_SHA384
    mov     dword [rbx + HS_NSECRET], 48
    mov     dword [rbx + HS_NSK], 48
    mov     dword [rbx + HS_NPK], 97
    mov     dword [rbx + HS_NDH], 48
    mov     dword [rbx + HS_MASK], 0xFF
    jmp     .kdf
.p521:
    mov     dword [rbx + HS_KEM_HASH], HTTPASM_HASH_SHA512
    mov     dword [rbx + HS_NSECRET], 64
    mov     dword [rbx + HS_NSK], 66
    mov     dword [rbx + HS_NPK], 133
    mov     dword [rbx + HS_NDH], 66
    mov     dword [rbx + HS_MASK], 0x01
    jmp     .kdf
.x25519:
    mov     dword [rbx + HS_KEM_HASH], HTTPASM_HASH_SHA256
    mov     dword [rbx + HS_NSECRET], 32
    mov     dword [rbx + HS_NSK], 32
    mov     dword [rbx + HS_NPK], 32
    mov     dword [rbx + HS_NDH], 32
    mov     dword [rbx + HS_MASK], 0
    jmp     .kdf
.x448:
    mov     dword [rbx + HS_KEM_HASH], HTTPASM_HASH_SHA512
    mov     dword [rbx + HS_NSECRET], 64
    mov     dword [rbx + HS_NSK], 56
    mov     dword [rbx + HS_NPK], 56
    mov     dword [rbx + HS_NDH], 56
    mov     dword [rbx + HS_MASK], 0
.kdf:
    mov     dword [rbx + HS_KDF_HASH], HTTPASM_HASH_SHA256
    mov     dword [rbx + HS_NH], 32
    test    esi, esi
    jz      .aead                           ; (none given)
    cmp     esi, HTTPASM_HPKE_KDF_SHA256
    je      .aead
    mov     dword [rbx + HS_KDF_HASH], HTTPASM_HASH_SHA384
    mov     dword [rbx + HS_NH], 48
    cmp     esi, HTTPASM_HPKE_KDF_SHA384
    je      .aead
    mov     dword [rbx + HS_KDF_HASH], HTTPASM_HASH_SHA512
    mov     dword [rbx + HS_NH], 64
    cmp     esi, HTTPASM_HPKE_KDF_SHA512
    jne     .bad
.aead:
    mov     dword [rbx + HS_NK], 16
    cmp     edx, HTTPASM_HPKE_AEAD_AES128_GCM
    je      .ids
    mov     dword [rbx + HS_NK], 32
    cmp     edx, HTTPASM_HPKE_AEAD_AES256_GCM
    je      .ids
    cmp     edx, HTTPASM_HPKE_AEAD_CHACHA20_POLY1305
    je      .ids
    mov     dword [rbx + HS_NK], 0
    cmp     edx, HTTPASM_HPKE_AEAD_EXPORT_ONLY
    je      .ids
    test    edx, edx                        ; (none given)
    jnz     .bad
.ids:
    ; "KEM" || I2OSP(kem_id, 2); "HPKE" || kem_id || kdf_id || aead_id (each id big-endian)
    mov     dword [rbx + HS_KEM_SUITE], 0x004D454B   ; K E M, then kem_id's high octet's place
    mov     eax, edi
    xchg    al, ah
    mov     [rbx + HS_KEM_SUITE + 3], ax
    mov     dword [rbx + HS_SUITE], 0x454B5048       ; H P K E
    mov     eax, edi
    xchg    al, ah
    mov     [rbx + HS_SUITE + 4], ax
    mov     eax, esi
    xchg    al, ah
    mov     [rbx + HS_SUITE + 6], ax
    mov     eax, edx
    xchg    al, ah
    mov     [rbx + HS_SUITE + 8], ax
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; hp_hmac_init / hp_hmac_update / hp_hmac_final: the running HMAC at HO_HMAC under HO_HASH's hash
;   (crypto/hmac.asm's, dispatched): init(rsi = key, rdx = octets), update(rsi = data, rdx =
;   octets), final(rsi = out, the hash's octets; hmac's final wipes the context). Each is called
;   from an aligned body and tail-jumps into the C function, whose ret is the caller's. Clobber
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hp_hmac_init:
    lea     rdi, [rbx + HO_HMAC]
    mov     eax, [rbx + HO_HASH]
    cmp     eax, HTTPASM_HASH_SHA384
    je      httpasm_hmac_sha384_init
    cmp     eax, HTTPASM_HASH_SHA512
    je      httpasm_hmac_sha512_init
    jmp     httpasm_hmac_sha256_init
align 16
hp_hmac_update:
    lea     rdi, [rbx + HO_HMAC]
    mov     eax, [rbx + HO_HASH]
    cmp     eax, HTTPASM_HASH_SHA384
    je      httpasm_hmac_sha384_update
    cmp     eax, HTTPASM_HASH_SHA512
    je      httpasm_hmac_sha512_update
    jmp     httpasm_hmac_sha256_update
align 16
hp_hmac_final:
    lea     rdi, [rbx + HO_HMAC]
    mov     eax, [rbx + HO_HASH]
    cmp     eax, HTTPASM_HASH_SHA384
    je      httpasm_hmac_sha384_final
    cmp     eax, HTTPASM_HASH_SHA512
    je      httpasm_hmac_sha512_final
    jmp     httpasm_hmac_sha256_final

; hp_hash_length: eax = HO_HASH's digest octets (32, 48, 64). A leaf: eax only.
align 16
hp_hash_length:
    mov     eax, [rbx + HO_HASH]
    cmp     eax, HTTPASM_HASH_SHA384
    je      .h48
    cmp     eax, HTTPASM_HASH_SHA512
    je      .h64
    mov     eax, 32
    ret
.h48:
    mov     eax, 48
    ret
.h64:
    mov     eax, 64
    ret

; -----------------------------------------------------------------------------
; hp_head: the HMAC fed "HPKE-v1", the suite_id and the label (both labeled steps' middle), then
;   the operation's parts in order (HO_PARTS, HO_COUNT of them). Called from an aligned body
;   (the push realigns); clobbers the caller-saved registers; keeps r12.
; -----------------------------------------------------------------------------
align 16
hp_head:
    push    r12
    lea     rsi, [rel hp_version]
    mov     edx, HP_VERSION
    call    hp_hmac_update
    mov     rsi, [rbx + HO_SUITE]
    mov     rdx, [rbx + HO_SUITE_LENGTH]
    call    hp_hmac_update
    mov     rsi, [rbx + HO_LABEL]
    mov     rdx, [rbx + HO_LABEL_LENGTH]
    call    hp_hmac_update
    xor     r12d, r12d
.part:
    cmp     r12, [rbx + HO_COUNT]
    jae     .done
    mov     rax, r12
    shl     rax, 4                          ; (HP_PART: 16 octets)
    mov     rsi, [rbx + HO_PARTS + rax]
    mov     rdx, [rbx + HO_PARTS + rax + 8]
    call    hp_hmac_update                  ; (a part of 0 octets reads nothing)
    inc     r12
    jmp     .part
.done:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; hp_extract: rbx = the state with its labeled operation set (HO_HASH, HO_SUITE, HO_LABEL, HO_KEY
;   = the salt, HO_PARTS = the IKM, HO_OUT): LabeledExtract into HO_OUT (the hash's octets).
;   Called from an aligned body (realigns). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hp_extract:
    sub     rsp, 8
    mov     rsi, [rbx + HO_KEY]
    mov     rdx, [rbx + HO_KEY_LENGTH]
    call    hp_hmac_init
    call    hp_head
    mov     rsi, [rbx + HO_OUT]
    call    hp_hmac_final
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; hp_expand: rbx = the state with its labeled operation set (HO_HASH, HO_SUITE, HO_LABEL, HO_KEY
;   = the PRK, HO_PARTS = the info, HO_OUT, HO_L): LabeledExpand -> eax = 0 with HO_L octets at
;   HO_OUT (T(1) || T(2) || ..., T(i) = HMAC(PRK, T(i-1) || I2OSP(L, 2) || "HPKE-v1" || suite_id
;   || label || info || i)), or -1 when L > 255 * Nh (RFC 5869's limit; nothing written). T(i) is
;   wiped. Called from an aligned body (realigns). Clobbers the caller-saved registers; keeps r12,
;   r13.
; -----------------------------------------------------------------------------
align 16
hp_expand:
    push    r12
    push    r13
    sub     rsp, 8
    call    hp_hash_length
    mov     r13d, eax                       ; Nh
    imul    eax, eax, 255
    cmp     [rbx + HO_L], rax
    ja      .too_long
    mov     rax, [rbx + HO_L]
    xchg    al, ah
    mov     [rbx + HO_LENGTH2], ax          ; I2OSP(L, 2): L's high octet first
    mov     byte [rbx + HO_LENGTH2 + 8], 0  ; i
    xor     r12d, r12d                      ; the octets written
.block:
    cmp     r12, [rbx + HO_L]
    jae     .done
    inc     byte [rbx + HO_LENGTH2 + 8]
    mov     rsi, [rbx + HO_KEY]
    mov     rdx, [rbx + HO_KEY_LENGTH]
    call    hp_hmac_init
    cmp     byte [rbx + HO_LENGTH2 + 8], 1
    je      .first                          ; T(0) is empty
    lea     rsi, [rbx + HO_T]
    mov     edx, r13d
    call    hp_hmac_update
.first:
    lea     rsi, [rbx + HO_LENGTH2]
    mov     edx, 2
    call    hp_hmac_update
    call    hp_head
    lea     rsi, [rbx + HO_LENGTH2 + 8]
    mov     edx, 1
    call    hp_hmac_update
    lea     rsi, [rbx + HO_T]
    call    hp_hmac_final
    ; T(i)'s first min(Nh, what is left) octets out
    mov     rcx, [rbx + HO_L]
    sub     rcx, r12
    cmp     rcx, r13
    cmova   rcx, r13
    mov     rdi, [rbx + HO_OUT]
    add     rdi, r12
    lea     rsi, [rbx + HO_T]
    add     r12, rcx
    rep     movsb
    jmp     .block
.done:
    lea     rdi, [rbx + HO_T]               ; T(i) wiped (the PRK's output, secret)
    xor     eax, eax
    mov     ecx, 64 / 8
    rep     stosq
    xor     eax, eax
    jmp     .out
.too_long:
    mov     eax, -1
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; hp_op: a labeled operation's inputs - rdi = the label, esi = its octets, rdx = the key (salt or
;   PRK), rcx = its octets, r8 = the output, r9 = L (Expand's) - and its first part: r10 = its
;   address (0: no parts), r11 = its octets (more the caller adds after, raising HO_COUNT).
;   HO_HASH and the suite_id are hp_kem_op's or hp_schedule_op's. A leaf: rax only.
; -----------------------------------------------------------------------------
align 16
hp_op:
    mov     [rbx + HO_LABEL], rdi
    mov     [rbx + HO_LABEL_LENGTH], rsi
    mov     [rbx + HO_KEY], rdx
    mov     [rbx + HO_KEY_LENGTH], rcx
    mov     [rbx + HO_OUT], r8
    mov     [rbx + HO_L], r9
    mov     [rbx + HO_PARTS], r10
    mov     [rbx + HO_PARTS + 8], r11
    xor     eax, eax
    test    r10, r10
    setnz   al
    mov     [rbx + HO_COUNT], rax
    ret

; hp_kem_op / hp_schedule_op: HO_HASH and the suite_id: the KEM's (its KDF, "KEM" || kem_id) or
; the schedule's (the KDF, "HPKE" || the three ids). Leaves: rax only.
align 16
hp_kem_op:
    mov     eax, [rbx + HS_KEM_HASH]
    mov     [rbx + HO_HASH], eax
    lea     rax, [rbx + HS_KEM_SUITE]
    mov     [rbx + HO_SUITE], rax
    mov     qword [rbx + HO_SUITE_LENGTH], 5
    ret
align 16
hp_schedule_op:
    mov     eax, [rbx + HS_KDF_HASH]
    mov     [rbx + HO_HASH], eax
    lea     rax, [rbx + HS_SUITE]
    mov     [rbx + HO_SUITE], rax
    mov     qword [rbx + HO_SUITE_LENGTH], 10
    ret

; -----------------------------------------------------------------------------
; hp_public: rdi = out (Npk), rsi = a private key (Nsk) -> eax = 0, or -1 (a NIST scalar 0 or n
;   and over; X448's 4q, whose public key is all zeros), by the state's KEM. Called from an
;   aligned body: tail-jumps into the curve's C function, whose ret is the caller's (X25519's, a
;   void that never fails, wrapped).
; hp_dh: rdi = out (Ndh), rsi = a private key, rdx = a public key (Npk) -> eax = 0, or -1 (a
;   NIST key off its curve or a scalar out of range, an X25519/X448 output of zeros: 7.1.4's
;   checks; out then zeros). Tail-jumps likewise.
; -----------------------------------------------------------------------------
align 16
hp_public:
    mov     eax, [rbx + HS_KEM]
    cmp     eax, HTTPASM_HPKE_KEM_P256_SHA256
    je      httpasm_p256_public_key
    cmp     eax, HTTPASM_HPKE_KEM_P384_SHA384
    je      httpasm_p384_public_key
    cmp     eax, HTTPASM_HPKE_KEM_P521_SHA512
    je      httpasm_p521_public_key
    cmp     eax, HTTPASM_HPKE_KEM_X448_SHA512
    je      httpasm_x448_public_key
    sub     rsp, 8                          ; X25519's: void (never fails)
    call    httpasm_x25519_public_key
    add     rsp, 8
    xor     eax, eax
    ret
align 16
hp_dh:
    mov     eax, [rbx + HS_KEM]
    cmp     eax, HTTPASM_HPKE_KEM_P256_SHA256
    je      httpasm_p256_ecdh
    cmp     eax, HTTPASM_HPKE_KEM_P384_SHA384
    je      httpasm_p384_ecdh
    cmp     eax, HTTPASM_HPKE_KEM_P521_SHA512
    je      httpasm_p521_ecdh
    cmp     eax, HTTPASM_HPKE_KEM_X448_SHA512
    je      httpasm_x448
    jmp     httpasm_x25519

; -----------------------------------------------------------------------------
; hp_derive: rbx = the state (its KEM set), rsi = the IKM (Nsk octets at least: the callers
;   checked), rdx = its octets, rdi = the private key's out (Nsk), rcx = the public key's out
;   (Npk) -> eax = 0, or -1 (DeriveKeyPairError: no valid candidate in 256, or X448's 4q). RFC
;   9180 7.1.3 (the file's header); HS_PRK holds dkp_prk until the state is wiped. Called from an
;   aligned body (three pushes realign); clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hp_derive:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi                        ; sk
    mov     r13, rcx                        ; pk
    ; dkp_prk = LabeledExtract("", "dkp_prk", ikm)
    mov     r10, rsi
    mov     r11, rdx
    call    hp_kem_op
    lea     rdi, [rel hp_dkp_prk]
    mov     esi, hp_dkp_prk_LENGTH
    xor     edx, edx                        ; no salt: HMAC's key of no octets
    xor     ecx, ecx
    lea     r8, [rbx + HS_PRK]
    xor     r9d, r9d
    call    hp_op
    call    hp_extract
    mov     r14d, [rbx + HS_NSECRET]        ; dkp_prk's octets: the KEM hash's Nh
    cmp     dword [rbx + HS_MASK], 0
    jne     .nist
    ; X25519, X448: sk = LabeledExpand(dkp_prk, "sk", "", Nsk), used as it is (the curves clamp)
    lea     rdi, [rel hp_sk]
    mov     esi, hp_sk_LENGTH
    lea     rdx, [rbx + HS_PRK]
    mov     ecx, r14d
    mov     r8, r12
    mov     r9d, [rbx + HS_NSK]
    xor     r10d, r10d                      ; no info
    xor     r11d, r11d
    call    hp_op
    call    hp_expand
    mov     rdi, r13
    mov     rsi, r12
    call    hp_public
    HP_VERDICT                              ; (X448's 4q: never from a hash, and public then)
    jmp     .done
.nist:
    ; the first valid candidate = LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), Nsk), its
    ; first octet masked
    mov     byte [rbx + HS_COUNTER], 0
.candidate:
    lea     rdi, [rel hp_candidate]
    mov     esi, hp_candidate_LENGTH
    lea     rdx, [rbx + HS_PRK]
    mov     ecx, r14d
    mov     r8, r12
    mov     r9d, [rbx + HS_NSK]
    lea     r10, [rbx + HS_COUNTER]
    mov     r11d, 1
    call    hp_op
    call    hp_expand
    mov     al, [rbx + HS_MASK]
    and     [r12], al
    mov     rdi, r13
    mov     rsi, r12
    call    hp_public
    ; the candidate's verdict is public by design (7.1.3's loop: where it stops says nothing of
    ; the key it keeps)
    HP_VERDICT
    jz      .done
    inc     byte [rbx + HS_COUNTER]
    jnz     .candidate                      ; (the 256th tried: the octet wrapped to 0)
    mov     eax, -1
.done:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; hp_shared: rbx = the state with HS_DH (ecx = its octets: one DH output or two) and the
;   kem_context's keys in HS_PK_E, HS_PK_R and (r8d = 3: authenticated) HS_PK_S -> HS_SHARED =
;   ExtractAndExpand(dh, enc || pkRm (|| pkSm)) (RFC 9180 4.1). Called from an aligned body (two
;   pushes and 8 realign); clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hp_shared:
    push    r12
    push    r13
    sub     rsp, 8
    mov     r12d, ecx                       ; dh's octets
    mov     r13d, r8d                       ; the kem_context's parts: 2 or 3
    ; eae_prk = LabeledExtract("", "eae_prk", dh)
    call    hp_kem_op
    lea     rdi, [rel hp_eae_prk]
    mov     esi, hp_eae_prk_LENGTH
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rbx + HS_PRK]
    xor     r9d, r9d
    lea     r10, [rbx + HS_DH]
    mov     r11d, r12d
    call    hp_op
    call    hp_extract
    ; shared_secret = LabeledExpand(eae_prk, "shared_secret", kem_context, Nsecret)
    lea     rdi, [rel hp_shared_secret]
    mov     esi, hp_shared_secret_LENGTH
    lea     rdx, [rbx + HS_PRK]
    mov     ecx, [rbx + HS_NSECRET]         ; (the KEM hash's Nh: eae_prk's octets)
    lea     r8, [rbx + HS_SHARED]
    mov     r9d, [rbx + HS_NSECRET]
    lea     r10, [rbx + HS_PK_E]
    mov     r11d, [rbx + HS_NPK]
    call    hp_op
    lea     rax, [rbx + HS_PK_R]
    mov     [rbx + HO_PARTS + HP_PART], rax
    mov     eax, [rbx + HS_NPK]
    mov     [rbx + HO_PARTS + HP_PART + 8], rax
    lea     rax, [rbx + HS_PK_S]
    mov     [rbx + HO_PARTS + 2 * HP_PART], rax
    mov     eax, [rbx + HS_NPK]
    mov     [rbx + HO_PARTS + 2 * HP_PART + 8], rax
    mov     [rbx + HO_COUNT], r13           ; (2: the third part left out)
    call    hp_expand                       ; (L = Nsecret: within 255 Nh)
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; hp_schedule: rbx = the state with HS_SHARED set, r12 = the parameters (httpasm_hpke_params),
;   r13 = the context, r14d = the role (HP_SENDER, HP_RECEIVER) -> the context set up: its suite,
;   mode and role, key and base_nonce (an AEAD's: AES-GCM's key prepared), exporter_secret, the
;   sequence at 0 (RFC 9180 5.1's KeySchedule). Called from an aligned body (realigns); clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hp_schedule:
    sub     rsp, 8
    call    hp_schedule_op
    ; psk_id_hash = LabeledExtract("", "psk_id_hash", psk_id); info_hash likewise of info (an
    ; absent one a part of no octets: default_psk_id and an empty info are "")
    lea     rdi, [rel hp_psk_id_hash]
    mov     esi, hp_psk_id_hash_LENGTH
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rbx + HS_PSK_ID_HASH]
    xor     r9d, r9d
    lea     r10, [rbx + HS_PSK_ID_HASH]
    xor     r11d, r11d
    mov     rax, [r12 + httpasm_hpke_params.psk_id]
    test    rax, rax
    jz      .no_psk_id
    mov     r10, rax
    mov     r11, [r12 + httpasm_hpke_params.psk_id_length]
.no_psk_id:
    call    hp_op
    call    hp_extract
    lea     rdi, [rel hp_info_hash]
    mov     esi, hp_info_hash_LENGTH
    xor     edx, edx
    xor     ecx, ecx
    lea     r8, [rbx + HS_INFO_HASH]
    xor     r9d, r9d
    lea     r10, [rbx + HS_INFO_HASH]
    xor     r11d, r11d
    mov     rax, [r12 + httpasm_hpke_params.info]
    test    rax, rax
    jz      .no_info
    mov     r10, rax
    mov     r11, [r12 + httpasm_hpke_params.info_length]
.no_info:
    call    hp_op
    call    hp_extract
    ; key_schedule_context = mode || psk_id_hash || info_hash
    movzx   eax, byte [r12 + httpasm_hpke_params.mode]
    mov     [rbx + HS_KSC], al
    lea     rdi, [rbx + HS_KSC + 1]
    lea     rsi, [rbx + HS_PSK_ID_HASH]
    mov     ecx, [rbx + HS_NH]
    rep     movsb
    lea     rsi, [rbx + HS_INFO_HASH]
    mov     ecx, [rbx + HS_NH]
    rep     movsb
    ; secret = LabeledExtract(shared_secret, "secret", psk) (default_psk "": a part of no octets)
    lea     rdi, [rel hp_secret]
    mov     esi, hp_secret_LENGTH
    lea     rdx, [rbx + HS_SHARED]
    mov     ecx, [rbx + HS_NSECRET]
    lea     r8, [rbx + HS_SECRET]
    xor     r9d, r9d
    lea     r10, [rbx + HS_SECRET]
    xor     r11d, r11d
    mov     rax, [r12 + httpasm_hpke_params.psk]
    test    rax, rax
    jz      .no_psk
    mov     r10, rax
    mov     r11, [r12 + httpasm_hpke_params.psk_length]
.no_psk:
    call    hp_op
    call    hp_extract
    ; the context's fields
    mov     eax, [rbx + HS_KEM]
    mov     [r13 + httpasm_hpke_context.kem], ax
    mov     eax, [rbx + HS_KDF]
    mov     [r13 + httpasm_hpke_context.kdf], ax
    mov     eax, [rbx + HS_AEAD]
    mov     [r13 + httpasm_hpke_context.aead], ax
    movzx   eax, byte [r12 + httpasm_hpke_params.mode]
    mov     [r13 + httpasm_hpke_context.mode], al
    mov     [r13 + httpasm_hpke_context.role], r14b
    mov     eax, [rbx + HS_NK]
    mov     [r13 + httpasm_hpke_context.key_length], eax
    mov     eax, [rbx + HS_NH]
    mov     [r13 + httpasm_hpke_context.hash_length], eax
    mov     qword [r13 + httpasm_hpke_context.sequence], 0
    mov     dword [r13 + httpasm_hpke_context.reserved], 0
    ; key and base_nonce (none for export-only), exporter_secret; each L within 255 Nh
    cmp     dword [rbx + HS_NK], 0
    je      .exporter
    lea     rdi, [rel hp_key]
    mov     esi, hp_key_LENGTH
    lea     rdx, [rbx + HS_SECRET]
    mov     ecx, [rbx + HS_NH]
    lea     r8, [r13 + httpasm_hpke_context.key]
    mov     r9d, [rbx + HS_NK]
    lea     r10, [rbx + HS_KSC]
    mov     r11d, [rbx + HS_NH]
    lea     r11d, [r11 * 2 + 1]             ; the context's octets: 1 + 2 Nh
    call    hp_op
    call    hp_expand
    lea     rdi, [rel hp_base_nonce]
    mov     esi, hp_base_nonce_LENGTH
    lea     rdx, [rbx + HS_SECRET]
    mov     ecx, [rbx + HS_NH]
    lea     r8, [r13 + httpasm_hpke_context.base_nonce]
    mov     r9d, HTTPASM_HPKE_NONCE
    lea     r10, [rbx + HS_KSC]
    mov     r11d, [rbx + HS_NH]
    lea     r11d, [r11 * 2 + 1]
    call    hp_op
    call    hp_expand
.exporter:
    lea     rdi, [rel hp_exp]
    mov     esi, hp_exp_LENGTH
    lea     rdx, [rbx + HS_SECRET]
    mov     ecx, [rbx + HS_NH]
    lea     r8, [r13 + httpasm_hpke_context.exporter_secret]
    mov     r9d, [rbx + HS_NH]
    lea     r10, [rbx + HS_KSC]
    mov     r11d, [rbx + HS_NH]
    lea     r11d, [r11 * 2 + 1]
    call    hp_op
    call    hp_expand
    ; AES-GCM's key prepared once (ChaCha20-Poly1305 takes .key's octets as they are)
    mov     eax, [rbx + HS_AEAD]
    cmp     eax, HTTPASM_HPKE_AEAD_AES256_GCM
    ja      .prepared
    lea     rdi, [r13 + httpasm_hpke_context.aead_key]
    lea     rsi, [r13 + httpasm_hpke_context.key]
    mov     edx, [rbx + HS_NK]
    call    httpasm_aes_gcm_init            ; (16 or 32 octets: never refused)
.prepared:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; hp_params: rbx = the state, r12 = the parameters, r14d = the role -> eax = 0 with the suite
;   set, or -1: an unknown kem, kdf or aead (none of them may be 0 here), a mode past 3, a
;   reserved field set, a length without its pointer, PSK inputs against 5.1.2 (psk and psk_id
;   both or neither, 5.1-4; psk modes with them, the others without; a PSK under 32 octets), the
;   keys each role and mode needs missing or of the wrong length (the sender: peer = pkR, Npk;
;   with auth, key = skS, Nsk; the recipient: key = skR, Nsk; with auth, peer = pkS, Npk), a
;   sender's ikm under Nsk octets, or a sender with neither an ikm nor a random source. A leaf
;   but for hp_suite (a leaf too).
; -----------------------------------------------------------------------------
align 16
hp_params:
    movzx   edi, word [r12 + httpasm_hpke_params.kem]
    movzx   esi, word [r12 + httpasm_hpke_params.kdf]
    movzx   edx, word [r12 + httpasm_hpke_params.aead]
    test    esi, esi
    jz      .bad                            ; (hp_suite lets 0 pass: a setup needs both)
    test    edx, edx
    jz      .bad
    call    hp_suite
    test    eax, eax
    jnz     .bad
    cmp     byte [r12 + httpasm_hpke_params.reserved0], 0
    jne     .bad
    mov     rax, [r12 + httpasm_hpke_params.reserved]
    or      rax, [r12 + httpasm_hpke_params.reserved + 8]
    jnz     .bad
    movzx   ecx, byte [r12 + httpasm_hpke_params.mode]
    cmp     ecx, HTTPASM_HPKE_MODE_AUTH_PSK
    ja      .bad
    ; every length with its pointer
%macro HP_GIVEN 2
    cmp     qword [r12 + httpasm_hpke_params.%2], 0
    jne     %%given
    cmp     qword [r12 + httpasm_hpke_params.%1], 0
    jne     .bad                            ; a length without its octets
%%given:
%endmacro
    HP_GIVEN info_length, info
    HP_GIVEN psk_length, psk
    HP_GIVEN psk_id_length, psk_id
    HP_GIVEN peer_length, peer
    HP_GIVEN key_length, key
    HP_GIVEN ikm_length, ikm
    ; 5.1.2's VerifyPSKInputs: psk and psk_id together (a non-default value is one of octets);
    ; with them the psk modes (1, 3), without them the others; a PSK of 32 octets at least
    mov     rax, [r12 + httpasm_hpke_params.psk_length]
    mov     rdx, [r12 + httpasm_hpke_params.psk_id_length]
    test    rax, rax
    setnz   al
    test    rdx, rdx
    setnz   dl
    cmp     al, dl
    jne     .bad                            ; one without the other
    mov     dl, cl
    and     dl, HTTPASM_HPKE_MODE_PSK       ; modes 1 and 3 take a PSK
    cmp     al, dl
    jne     .bad                            ; given when not needed, or missing
    test    al, al
    jz      .keys
    cmp     qword [r12 + httpasm_hpke_params.psk_length], HTTPASM_HPKE_PSK_MIN
    jb      .bad
.keys:
    ; the keys: by role and by mode (2 and 3 authenticate the sender)
    mov     eax, [rbx + HS_NPK]
    mov     edx, [rbx + HS_NSK]
    cmp     r14d, HP_SENDER
    jne     .recipient
    cmp     [r12 + httpasm_hpke_params.peer_length], rax
    jne     .bad                            ; pkR
    test    ecx, HTTPASM_HPKE_MODE_AUTH
    jz      .sender_key
    cmp     [r12 + httpasm_hpke_params.key_length], rdx
    jne     .bad                            ; skS
    jmp     .ephemeral
.sender_key:
    cmp     qword [r12 + httpasm_hpke_params.key_length], 0
    jne     .bad                            ; a key the mode does not take
.ephemeral:
    cmp     qword [r12 + httpasm_hpke_params.ikm], 0
    je      .drawn
    cmp     [r12 + httpasm_hpke_params.ikm_length], rdx
    jb      .bad                            ; 7.1.3-1: Nsk octets at least
    jmp     .good
.drawn:
    cmp     qword [r12 + httpasm_hpke_params.random], 0
    je      .bad
    jmp     .good
.recipient:
    cmp     [r12 + httpasm_hpke_params.key_length], rdx
    jne     .bad                            ; skR
    cmp     qword [r12 + httpasm_hpke_params.ikm_length], 0
    jne     .bad                            ; an ephemeral key's material: the sender's alone
    test    ecx, HTTPASM_HPKE_MODE_AUTH
    jz      .no_peer
    cmp     [r12 + httpasm_hpke_params.peer_length], rax
    jne     .bad                            ; pkS
    jmp     .good
.no_peer:
    cmp     qword [r12 + httpasm_hpke_params.peer_length], 0
    jne     .bad                            ; a peer key the mode does not take
.good:
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_hpke_setup_sender(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
;                                   uint8_t *enc, size_t capacity)
;   RFC 9180 5.1's SetupBaseS / SetupPSKS / SetupAuthS / SetupAuthPSKS by params->mode: the
;   ephemeral pair (DeriveKeyPair of params->ikm, or of Nsk octets drawn from params->random),
;   Encap or AuthEncap to params->peer (pkR, with params->key = skS for the auth modes), the
;   context set up for Seal and Export. enc[0..Npk) = the encapsulated key. Returns Npk; -1 for
;   parameters hp_params refuses, a pkR off its curve or giving an X25519/X448 zero secret, an
;   skS out of range, DeriveKeyPairError; -2 when capacity is under Npk (checked after the
;   parameters; nothing done); -3 when the random source fails. The context is wiped on -1 and
;   -3. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_setup_sender:function (httpasm_hpke_setup_sender.end - httpasm_hpke_setup_sender)
align 16
httpasm_hpke_setup_sender:
    HP_ENTER
    mov     r13, rdi                        ; the context
    mov     r12, rsi                        ; the parameters
    mov     r15, rdx                        ; enc
    mov     rbp, rcx                        ; its room
    mov     r14d, HP_SENDER
    call    hp_params
    test    eax, eax
    jnz     .invalid
    mov     eax, [rbx + HS_NPK]
    cmp     rbp, rax
    jb      .small
    test    r15, r15
    jz      .invalid                        ; (room claimed without its octets)
    ; the ephemeral pair: of the caller's ikm, or of Nsk drawn octets (7.1.3's GenerateKeyPair)
    mov     rsi, [r12 + httpasm_hpke_params.ikm]
    mov     rdx, [r12 + httpasm_hpke_params.ikm_length]
    test    rsi, rsi
    jnz     .derive
    mov     rdi, [r12 + httpasm_hpke_params.random_context]   ; random(context, out, length)
    lea     rsi, [rbx + HS_IKM]
    mov     edx, [rbx + HS_NSK]
    call    [r12 + httpasm_hpke_params.random]
    test    eax, eax
    jnz     .random_failed
    lea     rsi, [rbx + HS_IKM]
    mov     edx, [rbx + HS_NSK]
.derive:
    lea     rdi, [rbx + HS_SK]
    lea     rcx, [rbx + HS_PK_E]
    call    hp_derive
    test    eax, eax                        ; (hp_derive declassified its verdict)
    jnz     .invalid
    ; dh = DH(skE, pkR) (|| DH(skS, pkR)); pkRm as given, pkSm = pk(skS)
    lea     rdi, [rbx + HS_PK_R]
    mov     rsi, [r12 + httpasm_hpke_params.peer]
    mov     ecx, [rbx + HS_NPK]
    rep     movsb
    lea     rdi, [rbx + HS_DH]
    lea     rsi, [rbx + HS_SK]
    lea     rdx, [rbx + HS_PK_R]
    call    hp_dh
    HP_VERDICT                              ; (pkR refused: the setup fails visibly)
    jnz     .invalid
    mov     r8d, 2                          ; the kem_context's parts: enc, pkRm
    test    byte [r12 + httpasm_hpke_params.mode], HTTPASM_HPKE_MODE_AUTH
    jz      .shared
    lea     rdi, [rbx + HS_PK_S]
    mov     rsi, [r12 + httpasm_hpke_params.key]
    call    hp_public                       ; pkSm = pk(skS)
    HP_VERDICT                              ; (skS out of range: refused visibly)
    jnz     .invalid
    mov     eax, [rbx + HS_NDH]
    lea     rdi, [rbx + HS_DH + rax]
    mov     rsi, [r12 + httpasm_hpke_params.key]
    lea     rdx, [rbx + HS_PK_R]
    call    hp_dh
    HP_VERDICT
    jnz     .invalid                        ; (never: pkR passed the first DH and skS pk(skS); kept
                                            ; for the calls' contract - tests/coverage/unreachable.tsv)
    mov     r8d, 3                          ; and pkSm
.shared:
    mov     ecx, [rbx + HS_NDH]
    cmp     r8d, 3
    jne     .one_dh
    add     ecx, ecx
.one_dh:
    call    hp_shared
    call    hp_schedule
    ; enc = pkE
    mov     rdi, r15
    lea     rsi, [rbx + HS_PK_E]
    mov     ecx, [rbx + HS_NPK]
    rep     movsb
    mov     eax, [rbx + HS_NPK]
    jmp     .done
.small:
    mov     rax, -2
    jmp     .done
.random_failed:
    mov     rdi, r13
    call    .wipe
    mov     rax, -3
    jmp     .done
.invalid:
    mov     rdi, r13
    call    .wipe
    mov     rax, -1
.done:
    HP_LEAVE
; .wipe: rdi = the context, zeroed (a failed setup leaves nothing usable: role 0). A leaf.
.wipe:
    xor     eax, eax
    mov     ecx, httpasm_hpke_context_size / 8
    rep     stosq
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_hpke_setup_receiver(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
;                                 const uint8_t *enc, size_t enc_length)
;   RFC 9180 5.1's SetupBaseR / SetupPSKR / SetupAuthR / SetupAuthPSKR by params->mode: Decap or
;   AuthDecap of enc with params->key (skR; params->peer = pkS for the auth modes), the context set
;   up for Open and Export. Returns 0; -1 for parameters hp_params refuses, an enc not Npk octets
;   or off its curve or giving an X25519/X448 zero secret, an skR out of range, a pkS off its
;   curve (or giving a zero secret). The context is wiped on a failure. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_setup_receiver:function (httpasm_hpke_setup_receiver.end - httpasm_hpke_setup_receiver)
align 16
httpasm_hpke_setup_receiver:
    HP_ENTER
    mov     r13, rdi                        ; the context
    mov     r12, rsi                        ; the parameters
    mov     r15, rdx                        ; enc
    mov     rbp, rcx                        ; its octets
    mov     r14d, HP_RECEIVER
    call    hp_params
    test    eax, eax
    jnz     .invalid
    mov     eax, [rbx + HS_NPK]
    cmp     rbp, rax
    jne     .invalid
    test    r15, r15
    jz      .invalid
    lea     rdi, [rbx + HS_PK_E]
    mov     rsi, r15
    mov     ecx, eax
    rep     movsb
    ; pkRm = pk(skR); dh = DH(skR, pkE) (|| DH(skR, pkS))
    lea     rdi, [rbx + HS_PK_R]
    mov     rsi, [r12 + httpasm_hpke_params.key]
    call    hp_public
    HP_VERDICT                              ; (skR out of range: refused visibly)
    jnz     .invalid
    lea     rdi, [rbx + HS_DH]
    mov     rsi, [r12 + httpasm_hpke_params.key]
    lea     rdx, [rbx + HS_PK_E]
    call    hp_dh
    HP_VERDICT                              ; (enc refused)
    jnz     .invalid
    mov     r8d, 2
    test    byte [r12 + httpasm_hpke_params.mode], HTTPASM_HPKE_MODE_AUTH
    jz      .shared
    lea     rdi, [rbx + HS_PK_S]
    mov     rsi, [r12 + httpasm_hpke_params.peer]
    mov     ecx, [rbx + HS_NPK]
    rep     movsb
    mov     eax, [rbx + HS_NDH]
    lea     rdi, [rbx + HS_DH + rax]
    mov     rsi, [r12 + httpasm_hpke_params.key]
    lea     rdx, [rbx + HS_PK_S]
    call    hp_dh
    HP_VERDICT                              ; (pkS refused)
    jnz     .invalid
    mov     r8d, 3
.shared:
    mov     ecx, [rbx + HS_NDH]
    cmp     r8d, 3
    jne     .one_dh
    add     ecx, ecx
.one_dh:
    call    hp_shared
    call    hp_schedule
    xor     eax, eax
    jmp     .done
.invalid:
    mov     rdi, r13
    xor     eax, eax
    mov     ecx, httpasm_hpke_context_size / 8
    rep     stosq
    mov     eax, -1
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; hp_nonce: r13 = a context -> HS_NONCE (rbx's state) = base_nonce xor I2OSP(sequence, 12) (the
;   sequence's 8 octets big-endian in the nonce's last 8, its first 4 zero). A leaf: rax.
; -----------------------------------------------------------------------------
align 16
hp_nonce:
    mov     rax, [r13 + httpasm_hpke_context.base_nonce]
    mov     [rbx + HS_NONCE], rax
    mov     eax, [r13 + httpasm_hpke_context.base_nonce + 8]
    mov     [rbx + HS_NONCE + 8], eax
    mov     rax, [r13 + httpasm_hpke_context.sequence]
    bswap   rax
    xor     [rbx + HS_NONCE + 4], rax
    ret

; -----------------------------------------------------------------------------
; int64_t httpasm_hpke_seal(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
;                           const uint8_t *plaintext, size_t length, uint8_t *out)
;   RFC 9180 5.2's ContextS.Seal: out[0..length + 16) = the AEAD's ciphertext and tag under the
;   context's key and the sequence's nonce; the sequence + 1. Returns length + 16; -1 (nothing
;   written, the sequence kept) for a context not set up as a sender's (5.2-13#2: a recipient's
;   never seals), an export-only one, a sequence at its end (2^64 - 1: 5.2-14's
;   MessageLimitReachedError, the count kept in 64 bits), a length without its pointer, no out,
;   or a message past the AEAD's limits (AES-GCM's 2^36 - 32 octets, ChaCha20-Poly1305's 2^38 -
;   64). out may be plaintext (in place). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_seal:function (httpasm_hpke_seal.end - httpasm_hpke_seal)
align 16
httpasm_hpke_seal:
    HP_ENTER
    mov     r13, rdi                        ; the context
    mov     r12, rsi                        ; aad
    mov     r14, rdx                        ; its octets
    mov     r15, rcx                        ; the plaintext
    mov     rbp, r8                         ; its octets
    mov     [rbx + HS_SK], r9               ; out (kept in the state's slot)
    mov     rax, -1
    cmp     byte [r13 + httpasm_hpke_context.role], HP_SENDER
    jne     .done
    cmp     dword [r13 + httpasm_hpke_context.key_length], 0
    je      .done                           ; export-only
    cmp     qword [r13 + httpasm_hpke_context.sequence], -1
    je      .done
    test    r9, r9
    jz      .done                           ; (the tag goes to out + length: out always)
    test    r12, r12
    jnz     .aad
    test    r14, r14
    jnz     .done                           ; aad's length without its octets
.aad:
    test    r15, r15
    jnz     .plain
    test    rbp, rbp
    jnz     .done                           ; the plaintext's length without its octets
.plain:
    call    hp_nonce
    mov     r9, [rbx + HS_SK]               ; out
    lea     rax, [r9 + rbp]                 ; the tag after it
    sub     rsp, 16                         ; seal's 7th and 8th arguments (alignment kept)
    mov     [rsp], r9
    mov     [rsp + 8], rax
    movzx   eax, word [r13 + httpasm_hpke_context.aead]
    lea     rsi, [rbx + HS_NONCE]
    mov     rdx, r12
    mov     rcx, r14
    mov     r8, r15
    mov     r9, rbp
    cmp     eax, HTTPASM_HPKE_AEAD_CHACHA20_POLY1305
    je      .chacha
    lea     rdi, [r13 + httpasm_hpke_context.aead_key]   ; seal(key, nonce, aad, n, in, n, out, tag)
    call    httpasm_aes_gcm_seal
    jmp     .sealed
.chacha:
    lea     rdi, [r13 + httpasm_hpke_context.key]
    call    httpasm_chacha20_poly1305_seal
.sealed:
    add     rsp, 16
    test    eax, eax                        ; (a length past the AEAD's limit: public)
    mov     rax, -1
    jnz     .done
    inc     qword [r13 + httpasm_hpke_context.sequence]
    lea     rax, [rbp + HTTPASM_HPKE_TAG]
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_hpke_open(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
;                           const uint8_t *ciphertext, size_t length, uint8_t *out)
;   RFC 9180 5.2's ContextR.Open: out[0..length - 16) = the plaintext of ciphertext (its last 16
;   octets the tag) under the sequence's nonce; the sequence + 1 on success alone (9.7.1: the
;   ciphertexts in their order). Returns length - 16; -1 for a context not set up as a
;   recipient's (5.2-13#1: a sender's never opens), an export-only one, a sequence at its end, a
;   ciphertext under 16 octets or without its pointer, an aad length without its pointer, no out
;   for a plaintext of octets, or a tag that does not verify (OpenError: out[0..length - 16)
;   zeroed, the sequence kept). out may be ciphertext. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_open:function (httpasm_hpke_open.end - httpasm_hpke_open)
align 16
httpasm_hpke_open:
    HP_ENTER
    mov     r13, rdi
    mov     r12, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     rbp, r8
    mov     [rbx + HS_SK], r9               ; out
    mov     rax, -1
    cmp     byte [r13 + httpasm_hpke_context.role], HP_RECEIVER
    jne     .done
    cmp     dword [r13 + httpasm_hpke_context.key_length], 0
    je      .done
    cmp     qword [r13 + httpasm_hpke_context.sequence], -1
    je      .done
    cmp     rbp, HTTPASM_HPKE_TAG
    jb      .done
    test    r15, r15
    jz      .done
    test    r12, r12
    jnz     .aad
    test    r14, r14
    jnz     .done
.aad:
    sub     rbp, HTTPASM_HPKE_TAG           ; the plaintext's octets
    cmp     qword [rbx + HS_SK], 0
    jne     .out
    test    rbp, rbp
    jnz     .done                           ; octets to write, nowhere to write them
.out:
    call    hp_nonce
    lea     rax, [r15 + rbp]                ; the tag
    sub     rsp, 16                         ; open's 7th and 8th arguments
    mov     [rsp], rax
    mov     rax, [rbx + HS_SK]
    mov     [rsp + 8], rax
    movzx   eax, word [r13 + httpasm_hpke_context.aead]
    lea     rsi, [rbx + HS_NONCE]
    mov     rdx, r12
    mov     rcx, r14
    mov     r8, r15
    mov     r9, rbp
    cmp     eax, HTTPASM_HPKE_AEAD_CHACHA20_POLY1305
    je      .chacha
    lea     rdi, [r13 + httpasm_hpke_context.aead_key]   ; open(key, nonce, aad, n, in, n, tag, out)
    call    httpasm_aes_gcm_open
    jmp     .opened
.chacha:
    lea     rdi, [r13 + httpasm_hpke_context.key]
    call    httpasm_chacha20_poly1305_open
.opened:
    add     rsp, 16
    ; the tag's verdict is public by design (the AEAD's own: it decides what is published)
    HP_VERDICT
    mov     rax, -1
    jnz     .done
    inc     qword [r13 + httpasm_hpke_context.sequence]
    mov     rax, rbp
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; int httpasm_hpke_export(const httpasm_hpke_context *ctx, const uint8_t *exporter_context,
;                         size_t context_length, uint8_t *out, size_t length)
;   RFC 9180 5.3's Context.Export: out[0..length) = LabeledExpand(exporter_secret, "sec",
;   exporter_context, length), either role's (and export-only) context. Returns 0; -1 for a
;   context not set up, a length over 255 * Nh (5.3's bound for HKDF), a context length without
;   its pointer, or a length without out (nothing written). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_export:function (httpasm_hpke_export.end - httpasm_hpke_export)
align 16
httpasm_hpke_export:
    HP_ENTER
    mov     r13, rdi
    mov     r12, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     rbp, r8
    mov     rax, -1
    movzx   ecx, byte [r13 + httpasm_hpke_context.role]
    dec     ecx
    cmp     ecx, HP_RECEIVER - 1
    ja      .done                           ; neither role's: never set up (or wiped)
    test    r15, r15
    jnz     .out
    test    rbp, rbp
    jnz     .done                           ; octets to write, nowhere to write them
.out:
    test    r12, r12
    jnz     .given
    test    r14, r14
    jnz     .done                           ; a length without its octets
    lea     r12, [rbx + HS_PRK]             ; (an empty context: a part of no octets)
.given:
    movzx   edi, word [r13 + httpasm_hpke_context.kem]
    movzx   esi, word [r13 + httpasm_hpke_context.kdf]
    movzx   edx, word [r13 + httpasm_hpke_context.aead]
    call    hp_suite                        ; (the context's own ids: they were taken)
    call    hp_schedule_op
    lea     rdi, [rel hp_sec]
    mov     esi, hp_sec_LENGTH
    lea     rdx, [r13 + httpasm_hpke_context.exporter_secret]
    mov     ecx, [r13 + httpasm_hpke_context.hash_length]
    mov     r8, r15
    mov     r9, rbp
    mov     r10, r12
    mov     r11, r14
    call    hp_op
    call    hp_expand
    movsxd  rax, eax
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; int httpasm_hpke_derive_key_pair(uint32_t kem, const uint8_t *ikm, size_t ikm_length,
;                                  uint8_t *private_key, uint8_t *public_key)
;   RFC 9180 7.1.3's DeriveKeyPair: private_key[0..Nsk), public_key[0..Npk) of kem's suite from
;   ikm (Nsk octets at least: 7.1.3-1, held as a rule). The private key is SerializePrivateKey's
;   (X25519's and X448's unclamped: the curves clamp it at every use). Returns 0; -1 for an
;   unknown kem, an ikm shorter than Nsk (or NULL), no outputs, or DeriveKeyPairError (both
;   outputs zeroed). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_derive_key_pair:function (httpasm_hpke_derive_key_pair.end - httpasm_hpke_derive_key_pair)
align 16
httpasm_hpke_derive_key_pair:
    HP_ENTER
    mov     r12, rsi                        ; ikm
    mov     r13, rdx                        ; its octets
    mov     r14, rcx                        ; the private key's out
    mov     r15, r8                         ; the public key's out
    xor     esi, esi                        ; (no kdf, no aead: the KEM's alone)
    xor     edx, edx
    call    hp_suite
    test    eax, eax
    jnz     .bad
    test    r12, r12
    jz      .bad
    mov     eax, [rbx + HS_NSK]
    cmp     r13, rax
    jb      .bad
    test    r14, r14
    jz      .bad
    test    r15, r15
    jz      .bad
    mov     rsi, r12
    mov     rdx, r13
    mov     rdi, r14
    mov     rcx, r15
    call    hp_derive
    test    eax, eax
    jz      .done
    mov     rdi, r14                        ; DeriveKeyPairError: both outputs zeroed
    xor     eax, eax
    mov     ecx, [rbx + HS_NSK]
    rep     stosb
    mov     rdi, r15
    mov     ecx, [rbx + HS_NPK]
    rep     stosb
.bad:
    mov     eax, -1
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; int httpasm_hpke_public_key(uint32_t kem, const uint8_t *private_key, uint8_t *public_key)
;   SerializePublicKey(pk(sk)) (RFC 9180 7.1.1): public_key[0..Npk) of kem's private_key[0..Nsk)
;   - a NIST curve's 04 || x || y, X25519's and X448's u-coordinate. For a key from elsewhere (a
;   file, an ECH key's pair: httpasm_tls_ech_config_make derives its public key so). Returns 0;
;   -1 for an unknown kem or a key out of range (a NIST scalar 0 or n and over; X448's 4q:
;   public_key then zeros). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_hpke_public_key:function (httpasm_hpke_public_key.end - httpasm_hpke_public_key)
align 16
httpasm_hpke_public_key:
    HP_ENTER
    mov     r12, rsi                        ; the private key
    mov     r13, rdx                        ; the public key's out
    xor     esi, esi                        ; (no kdf, no aead: the KEM's alone)
    xor     edx, edx
    call    hp_suite
    test    eax, eax
    jnz     .done                           ; (eax -1)
    mov     rdi, r13
    mov     rsi, r12
    call    hp_public
    HP_VERDICT                              ; (a key refused as out of range: public by design)
    jz      .done
    mov     eax, -1                         ; (the curve's function zeroed the output)
.done:
    HP_LEAVE
.end:

; -----------------------------------------------------------------------------
; void httpasm_hpke_wipe(httpasm_hpke_context *ctx)
;   Zeroes a context (its key, nonce and exporter secret; role 0: nothing seals, opens or exports
;   with it after). Call it when done with one. A leaf: rax, rcx, rdi.
; -----------------------------------------------------------------------------
global httpasm_hpke_wipe:function (httpasm_hpke_wipe.end - httpasm_hpke_wipe)
align 16
httpasm_hpke_wipe:
    xor     eax, eax
    mov     ecx, httpasm_hpke_context_size / 8
    rep     stosq
    ret
.end:
