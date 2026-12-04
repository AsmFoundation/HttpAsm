; =============================================================================
; tls/schedule12.asm - TLS 1.2's key schedule under the engine's suites (M3 step 9a): the
; extended master secret (RFC 7627 4), the key block and the record keys it makes (RFC 5246 6.3),
; and a Finished message's verify_data (7.4.9) - each TLS 1.2's PRF (crypto/hmac.asm's
; httpasm_tls12_prf_sha256 / _sha384: RFC 5246 5, RFC 5289's SHA-384 suites) over its label:
;
;   pre_master_secret --PRF("extended master secret", session_hash)--> master_secret (48)
;   master_secret --PRF("key expansion", server_random + client_random)--> key_block:
;       client_write_key, server_write_key, client_write_IV, server_write_IV (AEAD: no MAC keys)
;   master_secret --PRF("client finished" / "server finished", Hash(handshake_messages))-->
;       verify_data (12)
;
; The session hash is the handshake's transcript through ClientKeyExchange (RFC 7627 3), hashed
; by the suite's PRF hash; the engine requires the extended master secret both ways (docs/
; DESIGN.md step 9: RFC 9325 3.5), so RFC 5246 8.1's "master secret" over the randoms is not
; here. The PRF's hash follows the suite: SHA-384 for the two AES-256-GCM suites, SHA-256 for
; the other four (RFC 5289 3, RFC 7905 2).
;
; Constant time: everything secret goes through HMAC (crypto/hmac.asm), constant time in its
; octets; this file chooses a PRF by the public hash or suite and copies public randoms. The key
; block, which holds both directions' keys, is wiped before the return.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_tls12_prf_sha256
extern httpasm_tls12_prf_sha384
extern httpasm_tls12_record_key_init
extern ha_tls12_suite

section .rodata
k2_ems:         db "extended master secret" ; (RFC 7627 4)
k2_ems_end:
k2_expand:      db "key expansion"          ; (RFC 5246 6.3)
k2_expand_end:
k2_client:      db "client finished"        ; (7.4.9)
k2_server:      db "server finished"
k2_finished_end:

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls12_master_secret(int hash, const uint8_t *premaster, size_t premaster_length,
;                                 const uint8_t *session_hash, uint8_t master[48])
;   The extended master secret (RFC 7627 4): PRF(pre_master_secret, "extended master secret",
;   session_hash)[0..48), under the PRF of `hash` - HTTPASM_HASH_SHA256 (session_hash 32 octets)
;   or HTTPASM_HASH_SHA384 (48: the AES-256-GCM suites'). The pre-master secret is the ECDHE
;   shared secret (RFC 8422 5.10: the x-coordinate, or X25519's and X448's output), any length.
;   master must not overlap session_hash (each PRF block reads it again); it may overlap the
;   pre-master secret, which keys the PRF before anything is written. Returns 0, or -1 for any
;   other hash (nothing written). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls12_master_secret:function (httpasm_tls12_master_secret.end - httpasm_tls12_master_secret)
align 16
httpasm_tls12_master_secret:
    mov     eax, 32
    cmp     edi, HTTPASM_HASH_SHA256
    je      .known
    mov     eax, 48
    cmp     edi, HTTPASM_HASH_SHA384
    jne     .bad
.known:
    sub     rsp, 24                         ; [rsp]: out, [rsp + 8]: its length (8 + 24: aligned)
    mov     [rsp], r8
    mov     qword [rsp + 8], HTTPASM_TLS12_MASTER
    ; prf(secret, secret_length, label, label_length, seed, seed_length, out, length)
    mov     r9, rax                         ; the session hash's octets
    mov     r8, rcx                         ; the session hash
    mov     r10d, edi                       ; (the hash, past the argument moves)
    mov     rdi, rsi
    mov     rsi, rdx
    lea     rdx, [rel k2_ems]
    mov     ecx, k2_ems_end - k2_ems
    cmp     r10d, HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_tls12_prf_sha256
    jmp     .made
.sha384:
    call    httpasm_tls12_prf_sha384
.made:
    add     rsp, 24
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls12_finished(int hash, const uint8_t master[48], int server,
;                            const uint8_t *transcript_hash, uint8_t verify_data[12])
;   A Finished message's verify_data (RFC 5246 7.4.9): PRF(master_secret, finished_label,
;   Hash(handshake_messages))[0..12), finished_label "server finished" when `server` is not 0,
;   "client finished" otherwise; transcript_hash is the handshake's hash through the message
;   before this Finished (Hash.length octets of `hash`: HTTPASM_HASH_SHA256 or _SHA384). The
;   receiver compares what it got with these octets in constant time (the engine's job). verify_data
;   must not overlap transcript_hash. Returns 0, or -1 for any other hash (nothing written).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls12_finished:function (httpasm_tls12_finished.end - httpasm_tls12_finished)
align 16
httpasm_tls12_finished:
    mov     eax, 32
    cmp     edi, HTTPASM_HASH_SHA256
    je      .known
    mov     eax, 48
    cmp     edi, HTTPASM_HASH_SHA384
    jne     .bad
.known:
    sub     rsp, 24                         ; [rsp]: out, [rsp + 8]: its length (8 + 24: aligned)
    mov     [rsp], r8
    mov     qword [rsp + 8], HTTPASM_TLS12_VERIFY_DATA
    mov     r9, rax                         ; the transcript hash's octets
    mov     r8, rcx                         ; the transcript hash
    mov     r10d, edi                       ; (the hash, past the argument moves)
    mov     rdi, rsi                        ; the master secret
    mov     esi, HTTPASM_TLS12_MASTER
    lea     rax, [rel k2_server]
    lea     rcx, [rel k2_client]
    test    edx, edx
    cmovnz  rcx, rax                        ; (both labels 15 octets)
    mov     rdx, rcx
    mov     ecx, k2_server - k2_client
    cmp     r10d, HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_tls12_prf_sha256
    jmp     .made
.sha384:
    call    httpasm_tls12_prf_sha384
.made:
    add     rsp, 24
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:
    times -((k2_server - k2_client) != (k2_finished_end - k2_server)) db 0   ; (one length for both)

; -----------------------------------------------------------------------------
; int httpasm_tls12_record_keys(int suite, const uint8_t master[48], const uint8_t client_random[32],
;                               const uint8_t server_random[32], httpasm_tls13_record_key *client,
;                               httpasm_tls13_record_key *server)
;   Both directions' record keys under `suite` (tls/record12.asm's six): the key block (RFC 5246
;   6.3) = PRF(master_secret, "key expansion", server_random + client_random), cut into
;   client_write_key, server_write_key, client_write_IV and server_write_IV (an AEAD suite's MAC
;   keys are empty: 6.2.3.3), and each key made from its pair by httpasm_tls12_record_key_init -
;   *client the client's writes (a server's read key, a client's write key), *server the
;   server's. The PRF is the suite's (SHA-384 for the AES-256-GCM pair, SHA-256 otherwise). The
;   keys must not overlap each other or the inputs. Returns 0, or -1 for any other suite (both
;   keys then all zeros). The key block is wiped. Clobbers the caller-saved registers.
;   Frame: the PRF's stack arguments at RK_ARGS, the seed (server_random || client_random) at
;   RK_SEED, the key block (88 octets at most: ChaCha20-Poly1305's 2 * (32 + 12)) at RK_BLOCK;
;   six pushes + RK_FRAME keep rsp 16-aligned.
; -----------------------------------------------------------------------------
RK_ARGS         equ 0
RK_SEED         equ 16
RK_BLOCK        equ RK_SEED + 64
RK_BLOCK_MAX    equ 2 * (32 + 12)
RK_FRAME        equ RK_BLOCK + RK_BLOCK_MAX
    times -((RK_FRAME % 16) != 8) db 0      ; (six pushes and the return address: 56)

global httpasm_tls12_record_keys:function (httpasm_tls12_record_keys.end - httpasm_tls12_record_keys)
align 16
httpasm_tls12_record_keys:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RK_FRAME
    mov     ebx, edi                        ; the suite
    mov     rbp, rsi                        ; the master secret
    mov     r12, r8                         ; the client's key
    mov     r13, r9                         ; the server's
    ; the seed: server_random + client_random (6.3: the master secret's order reversed)
    lea     rdi, [rsp + RK_SEED]
    mov     rsi, rcx
    mov     ecx, 32
    rep     movsb
    mov     rsi, rdx
    mov     ecx, 32
    rep     movsb
    mov     esi, ebx
    call    ha_tls12_suite                  ; -> eax = the key's octets, edx = the IV's
    test    eax, eax
    jz      .bad
    mov     r14d, eax
    mov     r15d, edx
    ; PRF(master_secret, "key expansion", seed) to 2 * (key + IV) octets
    lea     rax, [rsp + RK_BLOCK]
    mov     [rsp + RK_ARGS], rax
    lea     eax, [r14d + r15d]
    add     eax, eax
    mov     [rsp + RK_ARGS + 8], rax
    mov     rdi, rbp
    mov     esi, HTTPASM_TLS12_MASTER
    lea     rdx, [rel k2_expand]
    mov     ecx, k2_expand_end - k2_expand
    lea     r8, [rsp + RK_SEED]
    mov     r9d, 64
    cmp     ebx, HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384
    je      .sha384
    cmp     ebx, HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384
    je      .sha384
    call    httpasm_tls12_prf_sha256
    jmp     .expanded
.sha384:
    call    httpasm_tls12_prf_sha384
.expanded:
    ; client_write_key at 0, server_write_key at key, client_write_IV at 2 * key,
    ; server_write_IV after it (6.3's order)
    mov     rdi, r12
    mov     esi, ebx
    lea     rdx, [rsp + RK_BLOCK]
    lea     rcx, [rsp + r14 * 2 + RK_BLOCK]
    call    httpasm_tls12_record_key_init   ; (0: the suite was checked)
    mov     rdi, r13
    mov     esi, ebx
    lea     rdx, [rsp + r14 + RK_BLOCK]
    lea     rcx, [rsp + r14 * 2 + RK_BLOCK]
    add     rcx, r15
    call    httpasm_tls12_record_key_init
    lea     rdi, [rsp + RK_BLOCK]           ; the key block: both directions' keys
    xor     eax, eax
    mov     ecx, RK_BLOCK_MAX
    rep     stosb
.done:
    add     rsp, RK_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.bad:
    xor     eax, eax                        ; both keys all zeros: no suite's
    mov     rdi, r12
    mov     ecx, httpasm_tls13_record_key_size / 8
    rep     stosq
    mov     rdi, r13
    mov     ecx, httpasm_tls13_record_key_size / 8
    rep     stosq
    mov     eax, -1
    jmp     .done
.end:
