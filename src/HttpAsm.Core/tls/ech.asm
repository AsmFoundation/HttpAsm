; =============================================================================
; tls/ech.asm - Encrypted Client Hello (RFC 9849, M2 step 4f5): a client encrypts its real
; ClientHello (ClientHelloInner: the server name it wants, its protocols, its session) to a key a
; server published in an ECHConfig, inside an outer ClientHello naming the server's public_name;
; a server holding the key opens it and answers the inner hello, confirming so in its
; ServerHello's random; one that cannot answers the outer hello and sends its current ECHConfigs
; back (retry configs). HPKE (crypto/hpke.asm) seals and opens; here are the ECH layer's pieces
; the engines call:
;   ha_tls_ech_name_check   a public_name 6.1.7 takes (LDH, no IPv4 literal);
;   ha_tls_ech_config_read  an ECHConfig's fields, its syntax, and whether a client may use it;
;   httpasm_tls_ech_config_make  an ECHConfig from a key pair and its parameters (the C ABI);
;   ha_tls_ech_inner        ClientHelloInner rebuilt from EncodedClientHelloInner and the outer
;                           hello (5.1's decompression, linear, with every refusal it names);
;   ha_tls_ech_open         a server's opening of the outer hello's payload (7.1, 7.1.1);
;   ha_tls_ech_confirm      the acceptance confirmations (7.2, 7.2.1), both sides;
;   ha_tls_ech_choose       a client's config from an ECHConfigList (4, 6.1);
;   ha_tls_ech_grease       a client's GREASE encrypted_client_hello (6.2);
;   ha_tls_ech_outer        a client's ClientHelloOuter around its inner hello (5.1, 5.2, 6.1);
;   httpasm_tls13_ech       a connection's ECH state and a client's retry configs (the C ABI).
;
; Nothing here branches on a secret: the private keys are HPKE's to use (constant time), and
; everything ECH itself reads - configurations, hellos, their decrypted inner hello, transcripts -
; is public (the inner hello is the client's own to keep from the network, not from the server
; that opened it; its octets drive the decompression as any hello's drive a reader).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_hpke_setup_receiver
extern httpasm_hpke_open
extern httpasm_hpke_wipe
extern httpasm_hpke_public_key
extern httpasm_tls13_extract
extern httpasm_tls13_expand_label
extern httpasm_hpke_setup_sender            ; (the client's: ha_tls_ech_outer)
extern httpasm_hpke_seal
extern httpasm_x25519_public_key            ; (GREASE's enc: ha_tls_ech_grease)
extern ha_tls_draw                          ; (tls/engine.asm)
extern ha_tls_out_free
extern ha_tls_out_plain
extern ha_tls_out_split
extern ha_tls_transcript_add
; (the SHA-2 updates and finals: tls/engine.inc's externs)

section .text

; (the ECH span's layout, ES_*: tls/engine.inc, which tls/config.asm and the engines share)

; -----------------------------------------------------------------------------
; ha_tls_ech_name_check: rsi = a public_name, rdx = its octets -> eax = 0 when it is one a client
;   may take (RFC 9849 6.1.7: a host name in preferred name syntax - dot-separated LDH labels of
;   1 to 63 octets, each beginning and ending with a letter or digit (RFC 1123 2.1's relaxation
;   of RFC 1034 3.5's leading letter), no leading or trailing dot - whose last label is neither
;   all digits nor "0x" or "0X" followed by hex digits: either would read as an IPv4 literal),
;   1 to HTTPASM_TLS_SERVER_NAME_MAX octets (the outer hello's server_name carries it); -1
;   otherwise. Unlike a server_name (ha_tls_host_name_check), no underscore: LDH is letters,
;   digits, hyphens. A leaf: clobbers rax, rcx, rdx, rsi, r8, r9, r10.
; -----------------------------------------------------------------------------
global ha_tls_ech_name_check:function hidden (ha_tls_ech_name_check.end - ha_tls_ech_name_check)
align 16
ha_tls_ech_name_check:
    lea     rax, [rdx - 1]
    cmp     rax, HTTPASM_TLS_SERVER_NAME_MAX - 1
    ja      .bad                            ; empty, or past what server_name carries
    add     rdx, rsi                        ; the end
    xor     ecx, ecx                        ; the label's octets so far
    xor     r8d, r8d                        ; the label's last octet so far
    mov     r10, rsi                        ; the label's start
.next:
    cmp     rsi, rdx
    je      .end_label
    movzx   eax, byte [rsi]
    inc     rsi
    cmp     eax, '.'
    je      .dot
    inc     ecx
    cmp     ecx, 63
    ja      .bad                            ; a label past 63 octets
    mov     r8d, eax
    lea     r9d, [rax - '0']
    cmp     r9d, 9
    jbe     .next                           ; a digit
    cmp     eax, '-'
    jne     .letter
    cmp     ecx, 1
    je      .bad                            ; a label beginning with a hyphen
    jmp     .next
.letter:
    or      eax, 0x20                       ; (cases folded for the range test alone)
    sub     eax, 'a'
    cmp     eax, 'z' - 'a'
    jbe     .next
    jmp     .bad                            ; an underscore, a colon, a space, non-ASCII
.dot:
    test    ecx, ecx
    jz      .bad                            ; an empty label: a leading or doubled dot
    cmp     r8d, '-'
    je      .bad                            ; a label ending with a hyphen
    xor     ecx, ecx
    mov     r10, rsi
    jmp     .next
.end_label:
    test    ecx, ecx
    jz      .bad                            ; a trailing dot
    cmp     r8d, '-'
    je      .bad                            ; the last label ending with a hyphen
    ; the last label (r10, ecx octets): all digits, or 0x / 0X then hex digits, is an address
    xor     r8d, r8d                        ; the octet at
    cmp     ecx, 2
    jb      .digits
    cmp     byte [r10], '0'
    jne     .digits
    movzx   eax, byte [r10 + 1]
    or      eax, 0x20
    cmp     eax, 'x'
    jne     .digits
    mov     r8d, 2                          ; "0x": the rest hex digits (possibly none) is a number
.hex:
    cmp     r8d, ecx
    jae     .bad
    movzx   eax, byte [r10 + r8]
    inc     r8d
    lea     r9d, [rax - '0']
    cmp     r9d, 9
    jbe     .hex
    or      eax, 0x20
    sub     eax, 'a'
    cmp     eax, 'f' - 'a'
    jbe     .hex
    jmp     .good                           ; a non-hex octet after 0x: a name
.digits:
    cmp     r8d, ecx
    jae     .bad                            ; every octet a digit
    movzx   eax, byte [r10 + r8]
    inc     r8d
    sub     eax, '0'
    cmp     eax, 9
    jbe     .digits
.good:
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; (ha_tls_ech_config_read's fields, EC_*: tls/engine.inc, which tls/config.asm reads too)

; -----------------------------------------------------------------------------
; ha_tls_ech_config_read: rdi = the EC_* fields' room, rsi = an ECHConfig (its version first),
;   rdx = the octets that may hold it -> eax = 0 with the fields filled (EC_USABLE 0, or why a
;   client ignores it: another version, a KEM we lack or a key not Npk long, no suite of ours, a
;   public_name 6.1.7 rejects, an unknown mandatory extension), or -1 when it does not read: its
;   length past the octets; for version 0xfe0d, contents that are not ECHConfigContents exactly
;   (a field past the contents, octets after the extensions, a key of no octets, cipher_suites
;   not a list of 1 or more pairs of pairs, a public_name of no octets, an extension past the
;   block; a type twice is not looked for, see the walk). EC_SUITE is the first of cipher_suites
;   whose KDF and AEAD we have (export-only not among them: ECH must seal). A leaf but for the
;   name check (a leaf too): clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_tls_ech_config_read:function hidden (ha_tls_ech_config_read.end - ha_tls_ech_config_read)
align 16
ha_tls_ech_config_read:
    cmp     rdx, 4
    jb      .bad
    movzx   eax, word [rsi]
    xchg    al, ah
    mov     [rdi + EC_VERSION], eax
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    lea     r8, [rcx + 4]
    cmp     r8, rdx
    ja      .bad                            ; the length past the octets
    mov     [rdi + EC_LENGTH], r8
    mov     dword [rdi + EC_USABLE], EC_IGNORE_VERSION
    cmp     eax, HTTPASM_TLS_ECH_VERSION
    jne     .read                           ; another version: framed, not looked into
    ; ECHConfigContents: r8 = the cursor's octets left, rsi = the cursor
    add     rsi, 4
    mov     r8, rcx
    cmp     r8, 1 + 2 + 2
    jb      .bad
    movzx   eax, byte [rsi]
    mov     [rdi + EC_CONFIG_ID], eax
    movzx   eax, word [rsi + 1]
    xchg    al, ah
    mov     [rdi + EC_KEM], eax
    movzx   ecx, word [rsi + 3]             ; public_key<1..2^16-1>
    xchg    cl, ch
    test    ecx, ecx
    jz      .bad
    add     rsi, 5
    sub     r8, 5
    cmp     rcx, r8
    ja      .bad
    mov     [rdi + EC_KEY], rsi
    mov     [rdi + EC_KEY_LENGTH], rcx
    add     rsi, rcx
    sub     r8, rcx
    cmp     r8, 2
    jb      .bad
    movzx   ecx, word [rsi]                 ; cipher_suites<4..2^16-4>: pairs of uint16 pairs
    xchg    cl, ch
    test    ecx, ecx
    jz      .bad
    test    ecx, 3
    jnz     .bad
    add     rsi, 2
    sub     r8, 2
    cmp     rcx, r8
    ja      .bad
    mov     [rdi + EC_SUITES], rsi
    shr     ecx, 2
    mov     [rdi + EC_SUITE_COUNT], rcx
    lea     rsi, [rsi + rcx * 4]
    lea     rcx, [rcx * 4]
    sub     r8, rcx
    cmp     r8, 2
    jb      .bad
    movzx   eax, byte [rsi]                 ; maximum_name_length
    mov     [rdi + EC_MAX_NAME], eax
    movzx   ecx, byte [rsi + 1]             ; public_name<1..255>
    test    ecx, ecx
    jz      .bad
    add     rsi, 2
    sub     r8, 2
    cmp     rcx, r8
    ja      .bad
    mov     [rdi + EC_NAME], rsi
    mov     [rdi + EC_NAME_LENGTH], rcx
    add     rsi, rcx
    sub     r8, rcx
    cmp     r8, 2
    jb      .bad
    movzx   ecx, word [rsi]                 ; extensions<0..2^16-1>, exactly the rest
    xchg    cl, ch
    add     rsi, 2
    sub     r8, 2
    cmp     rcx, r8
    jne     .bad                            ; past the contents, or octets after them
    mov     [rdi + EC_EXTENSIONS], rsi
    mov     [rdi + EC_EXTENSIONS_LENGTH], rcx
    ; the extensions: whole, no type twice, none mandatory (we know none: 4.2)
    mov     dword [rdi + EC_USABLE], 0
    mov     r9, rsi                         ; the walk
    lea     r10, [rsi + rcx]                ; the end
.extension:
    cmp     r9, r10
    je      .extensions_read
    lea     rax, [r9 + 4]
    cmp     rax, r10
    ja      .bad
    movzx   ecx, word [r9 + 2]
    xchg    cl, ch
    add     rax, rcx
    cmp     rax, r10
    ja      .bad                            ; an extension past the block
    ; (a type twice is 4.2's MUST NOT on the sender, which the maker keeps; a reader that knows
    ; no ECHConfig extension loses nothing by not looking: comparing every pair would cost a
    ; peer's 64 KiB retry_configs 2^27 comparisons)
    test    byte [r9], 0x80
    jz      .optional                       ; the type's high bit clear: one we may ignore
    mov     dword [rdi + EC_USABLE], EC_IGNORE_MANDATORY
.optional:
    mov     r9, rax
    jmp     .extension
.extensions_read:
    cmp     dword [rdi + EC_USABLE], 0
    jne     .read
    ; the KEM and its key
    mov     eax, [rdi + EC_KEM]
    call    ha_tls_ech_npk                  ; -> eax = Npk, 0 for a KEM we lack
    cmp     rax, [rdi + EC_KEY_LENGTH]
    je      .kem_known
    mov     dword [rdi + EC_USABLE], EC_IGNORE_KEM
    jmp     .read
.kem_known:
    ; the first suite of ours
    mov     rsi, [rdi + EC_SUITES]
    mov     rcx, [rdi + EC_SUITE_COUNT]
.suite:
    test    rcx, rcx
    jz      .no_suite
    movzx   eax, word [rsi]                 ; kdf_id
    xchg    al, ah
    movzx   edx, word [rsi + 2]             ; aead_id
    xchg    dl, dh
    add     rsi, 4
    dec     rcx
    lea     r8d, [rax - 1]
    cmp     r8d, 2
    ja      .suite                          ; a KDF past HKDF-SHA512
    lea     r8d, [rdx - 1]
    cmp     r8d, 2
    ja      .suite                          ; an AEAD past ChaCha20Poly1305 (export-only too)
    shl     edx, 16
    or      eax, edx
    mov     [rdi + EC_SUITE], eax
    jmp     .name
.no_suite:
    mov     dword [rdi + EC_USABLE], EC_IGNORE_SUITES
    jmp     .read
.name:
    push    rdi
    mov     rsi, [rdi + EC_NAME]
    mov     rdx, [rdi + EC_NAME_LENGTH]
    call    ha_tls_ech_name_check
    pop     rdi
    test    eax, eax
    jz      .read
    mov     dword [rdi + EC_USABLE], EC_IGNORE_NAME
.read:
    xor     eax, eax
    ret
.bad:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_npk: eax = a kem_id -> eax = its Npk (RFC 9180 7.1: 65, 97, 133, 32, 56), 0 for one
;   we do not have. A leaf: eax only.
; -----------------------------------------------------------------------------
global ha_tls_ech_npk:function hidden (ha_tls_ech_npk.end - ha_tls_ech_npk)
align 16
ha_tls_ech_npk:
    cmp     eax, HTTPASM_HPKE_KEM_P256_SHA256
    je      .p256
    cmp     eax, HTTPASM_HPKE_KEM_P384_SHA384
    je      .p384
    cmp     eax, HTTPASM_HPKE_KEM_P521_SHA512
    je      .p521
    cmp     eax, HTTPASM_HPKE_KEM_X25519_SHA256
    je      .x25519
    cmp     eax, HTTPASM_HPKE_KEM_X448_SHA512
    je      .x448
    xor     eax, eax
    ret
.p256:
    mov     eax, 65
    ret
.p384:
    mov     eax, 97
    ret
.p521:
    mov     eax, 133
    ret
.x25519:
    mov     eax, 32
    ret
.x448:
    mov     eax, 56
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls_ech_config_make(uint8_t *out, size_t capacity,
;                                     const httpasm_tls_ech_config_params *params)
;   An ECHConfig (RFC 9849 4, version 0xfe0d) for a server to publish (in DNS, RFC 9848) and to
;   hold with its private key (httpasm_tls_ech_key): config_id, kem, the public key derived from
;   params->key (so the pair always matches: httpasm_hpke_public_key), cipher_suites from
;   params->suites (suite_count pairs of kdf_id then aead_id, host order: 1 to 16,383; each a KDF
;   1-3 and an AEAD 1-3 - export-only cannot seal a ClientHelloInner), maximum_name_length, the
;   public_name (ha_tls_ech_name_check: an LDH host name whose last label is no IPv4 literal),
;   and the extensions' octets as given (ECHConfigExtension entries, each whole, no type twice:
;   4.2; NULL with 0 for none). Returns its octets; -1 for parameters it refuses (a reserved
;   field set, an unknown KEM, a key not Nsk octets or out of range, a suite count or suite
;   refused, a public_name refused, extensions that do not read or repeat a type, contents past
;   2^16 - 1 octets, a length without its pointer); -2 when capacity is under its octets
;   (nothing written either way). An ECHConfigList (what a server's retry configs and a client's
;   options take) is a uint16 length, then ECHConfigs, most preferred first: the caller writes it.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
MC_PUBLIC       equ 0                       ; the public key (133 at most)
MC_TOTAL        equ 144                     ; the ECHConfig's octets
MC_FRAME        equ 152                     ; (entry 8 off, six pushes 8 off, this 8: 16-aligned at calls)

global httpasm_tls_ech_config_make:function (httpasm_tls_ech_config_make.end - httpasm_tls_ech_config_make)
align 16
httpasm_tls_ech_config_make:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, MC_FRAME
    mov     r12, rdi                        ; out
    mov     r13, rsi                        ; capacity
    mov     rbx, rdx                        ; the parameters
    mov     rax, [rbx + httpasm_tls_ech_config_params.reserved]
    or      rax, [rbx + httpasm_tls_ech_config_params.reserved + 8]
    jnz     .invalid
    ; the KEM, its key
    movzx   eax, word [rbx + httpasm_tls_ech_config_params.kem]
    call    ha_tls_ech_npk
    test    eax, eax
    jz      .invalid
    mov     r14d, eax                       ; Npk
    movzx   eax, word [rbx + httpasm_tls_ech_config_params.kem]
    call    ha_tls_ech_nsk
    cmp     [rbx + httpasm_tls_ech_config_params.key_length], rax
    jne     .invalid
    cmp     qword [rbx + httpasm_tls_ech_config_params.key], 0
    je      .invalid
    movzx   edi, word [rbx + httpasm_tls_ech_config_params.kem]
    mov     rsi, [rbx + httpasm_tls_ech_config_params.key]
    lea     rdx, [rsp + MC_PUBLIC]
    call    httpasm_hpke_public_key
    HA_DECLASSIFY rax                       ; (a key refused as out of range: public by design)
    test    eax, eax
    jnz     .invalid
    HA_DECLASSIFY_MEM rsp + MC_PUBLIC, 133  ; (the public key: what the config publishes)
    ; the suites
    mov     ecx, [rbx + httpasm_tls_ech_config_params.suite_count]
    lea     eax, [rcx - 1]
    cmp     eax, 16383 - 1
    ja      .invalid
    mov     rsi, [rbx + httpasm_tls_ech_config_params.suites]
    test    rsi, rsi
    jz      .invalid
.suite:
    movzx   eax, word [rsi]
    dec     eax
    cmp     eax, 2
    ja      .invalid                        ; a KDF past HKDF-SHA512
    movzx   eax, word [rsi + 2]
    dec     eax
    cmp     eax, 2
    ja      .invalid                        ; an AEAD past ChaCha20Poly1305, export-only among them
    add     rsi, 4
    dec     ecx
    jnz     .suite
    ; the public_name
    mov     rsi, [rbx + httpasm_tls_ech_config_params.public_name]
    mov     rdx, [rbx + httpasm_tls_ech_config_params.public_name_length]
    test    rsi, rsi
    jz      .invalid
    call    ha_tls_ech_name_check
    test    eax, eax
    jnz     .invalid
    ; the extensions: whole entries, no type twice (the caller's own octets: a pairwise check)
    mov     rsi, [rbx + httpasm_tls_ech_config_params.extensions]
    mov     rdx, [rbx + httpasm_tls_ech_config_params.extensions_length]
    test    rsi, rsi
    jnz     .extensions_given
    test    rdx, rdx
    jnz     .invalid                        ; a length without its octets
.extensions_given:
    cmp     rdx, 0xFFFF
    ja      .invalid
    lea     r8, [rsi + rdx]                 ; the end
    mov     r9, rsi
.extension:
    cmp     r9, r8
    je      .extensions_read
    lea     rax, [r9 + 4]
    cmp     rax, r8
    ja      .invalid
    movzx   ecx, word [r9 + 2]
    xchg    cl, ch
    add     rax, rcx
    cmp     rax, r8
    ja      .invalid                        ; an entry past the octets
    mov     r10, rsi                        ; every earlier entry: another type
    movzx   r11d, word [r9]
.earlier:
    cmp     r10, r9
    je      .unique
    cmp     [r10], r11w
    je      .invalid
    movzx   ecx, word [r10 + 2]
    xchg    cl, ch
    lea     r10, [r10 + rcx + 4]
    jmp     .earlier
.unique:
    mov     r9, rax
    jmp     .extension
.extensions_read:
    ; the contents' octets: config_id, kem, the key's, the suites', maximum_name_length, the
    ; name's, the extensions'
    mov     eax, [rbx + httpasm_tls_ech_config_params.suite_count]
    lea     rax, [r14 + rax * 4 + 1 + 2 + 2 + 2 + 1 + 1 + 2]
    add     rax, [rbx + httpasm_tls_ech_config_params.public_name_length]
    add     rax, [rbx + httpasm_tls_ech_config_params.extensions_length]
    cmp     rax, 0xFFFF
    ja      .invalid
    mov     r15, rax                        ; the contents
    lea     rax, [rax + 4]
    mov     [rsp + MC_TOTAL], rax
    cmp     r13, rax
    jb      .small
    ; ---- written: version, length, then the contents in order
    mov     rdi, r12
    mov     word [rdi], 0x0DFE              ; FE 0D
    mov     eax, r15d
    xchg    al, ah
    mov     [rdi + 2], ax
    movzx   eax, byte [rbx + httpasm_tls_ech_config_params.config_id]
    mov     [rdi + 4], al
    movzx   eax, word [rbx + httpasm_tls_ech_config_params.kem]
    xchg    al, ah
    mov     [rdi + 5], ax
    mov     eax, r14d
    xchg    al, ah
    mov     [rdi + 7], ax
    add     rdi, 9
    lea     rsi, [rsp + MC_PUBLIC]
    mov     ecx, r14d
    rep     movsb
    mov     eax, [rbx + httpasm_tls_ech_config_params.suite_count]
    shl     eax, 2
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    mov     rsi, [rbx + httpasm_tls_ech_config_params.suites]
    mov     ecx, [rbx + httpasm_tls_ech_config_params.suite_count]
.write_suite:
    movzx   eax, word [rsi]
    xchg    al, ah
    mov     [rdi], ax
    movzx   eax, word [rsi + 2]
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rsi, 4
    add     rdi, 4
    dec     ecx
    jnz     .write_suite
    movzx   eax, byte [rbx + httpasm_tls_ech_config_params.maximum_name_length]
    mov     [rdi], al
    mov     rcx, [rbx + httpasm_tls_ech_config_params.public_name_length]
    mov     [rdi + 1], cl
    add     rdi, 2
    mov     rsi, [rbx + httpasm_tls_ech_config_params.public_name]
    rep     movsb
    mov     rax, [rbx + httpasm_tls_ech_config_params.extensions_length]
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    mov     rcx, [rbx + httpasm_tls_ech_config_params.extensions_length]
    mov     rsi, [rbx + httpasm_tls_ech_config_params.extensions]
    rep     movsb                           ; (none: rcx 0)
    mov     rax, [rsp + MC_TOTAL]
    jmp     .done
.small:
    mov     rax, -2
    jmp     .done
.invalid:
    mov     rax, -1
.done:
    lea     rdi, [rsp + MC_PUBLIC]          ; (the public key: nothing secret, wiped as a habit
    mov     ecx, 136 / 8                    ;  of every frame holding key material)
    mov     r8, rax
    xor     eax, eax
    rep     stosq
    mov     rax, r8
    add     rsp, MC_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; ha_tls_ech_nsk: eax = a kem_id -> eax = its Nsk (32, 48, 66, 32, 56), 0 for one we lack. A leaf.
global ha_tls_ech_nsk:function hidden (ha_tls_ech_nsk.end - ha_tls_ech_nsk)
align 16
ha_tls_ech_nsk:
    cmp     eax, HTTPASM_HPKE_KEM_P256_SHA256
    je      .k32
    cmp     eax, HTTPASM_HPKE_KEM_X25519_SHA256
    je      .k32
    cmp     eax, HTTPASM_HPKE_KEM_P384_SHA384
    je      .k48
    cmp     eax, HTTPASM_HPKE_KEM_P521_SHA512
    je      .k66
    cmp     eax, HTTPASM_HPKE_KEM_X448_SHA512
    je      .k56
    xor     eax, eax
    ret
.k32:
    mov     eax, 32
    ret
.k48:
    mov     eax, 48
    ret
.k66:
    mov     eax, 66
    ret
.k56:
    mov     eax, 56
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_inner: rdi = the inner hello's room (a whole message: its 4-octet header first), rsi
;   = EncodedClientHelloInner (decrypted), rdx = its octets, rcx = ClientHelloOuter (the message,
;   its header first; read whole by httpasm_tls13_hello_read: its extensions are distinct and
;   whole), r8 = its octets, r9 = the room's octets -> rax = ClientHelloInner's octets (the
;   message), or minus an alert (RFC 9849 5.1): decode_error for a ClientHello body that does not
;   read; illegal_parameter for a legacy_session_id not empty, a non-zero padding octet, an
;   OuterExtensions list that is not 1 to 127 types, a type it names that is encrypted_client_hello
;   or that the outer hello lacks after the extensions taken before it (missing, named twice, or
;   out of the outer's order: each outer extension is taken once, walking forward - linear time,
;   5.1's SHOULD and 11's decompression bound), and an inner hello past the room. The inner hello:
;   the encoded one's body with the outer's legacy_session_id and the OuterExtensions replaced by
;   the outer's extensions they name, in place; the result is for httpasm_tls13_hello_read again
;   (its own rules). A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_tls_ech_inner:function hidden (ha_tls_ech_inner.end - ha_tls_ech_inner)
align 16
ha_tls_ech_inner:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi                        ; the room
    lea     r13, [rdi + r9]                 ; its end
    mov     r14, rsi                        ; the encoded body
    lea     r15, [rsi + rdx]                ; its end
    ; the outer's extensions: rbx = the walk's cursor, rbp = their end (the outer read whole:
    ; legacy_version, random, the session id, the suites, the compression methods, then the block)
    lea     rsi, [rcx + 4 + 2 + 32]
    movzx   eax, byte [rsi]
    mov     r10, rsi                        ; the outer's legacy_session_id (its length octet)
    lea     rsi, [rsi + rax + 1]
    movzx   eax, word [rsi]
    xchg    al, ah
    lea     rsi, [rsi + rax + 2]
    movzx   eax, byte [rsi]
    lea     rsi, [rsi + rax + 1]
    movzx   eax, word [rsi]
    xchg    al, ah
    lea     rbx, [rsi + 2]
    lea     rbp, [rbx + rax]
    ; ---- the encoded body's fixed part: legacy_version, random, an empty session id
    mov     rsi, r14
    lea     rax, [rsi + 2 + 32 + 1]
    cmp     rax, r15
    ja      .decode
    cmp     byte [rsi + 34], 0
    jne     .illegal                        ; its legacy_session_id must be the empty string
    ; the inner's header and fixed part, the outer's session id in place of the empty one
    lea     rdi, [r12 + 4]
    movzx   ecx, byte [r10]
    lea     rax, [rdi + 2 + 32 + 1 + rcx]
    cmp     rax, r13
    ja      .illegal                        ; past the room
    movsw                                   ; legacy_version
    mov     ecx, 32 / 8
    rep     movsq                           ; random
    inc     rsi                             ; (the empty session id)
    movzx   ecx, byte [r10]
    mov     [rdi], cl
    inc     rdi
    lea     rax, [r10 + 1]
    xchg    rsi, rax
    rep     movsb                           ; the outer's session id
    mov     rsi, rax
    ; cipher_suites<2..2^16-2> and legacy_compression_methods<1..2^8-1>, copied (their contents
    ; are httpasm_tls13_hello_read's to judge on the inner)
    lea     rax, [rsi + 2]
    cmp     rax, r15
    ja      .decode
    movzx   ecx, word [rsi]
    xchg    cl, ch
    lea     rcx, [rcx + 2]
    lea     rax, [rsi + rcx + 1]
    cmp     rax, r15
    ja      .decode
    movzx   eax, byte [rsi + rcx]
    lea     rcx, [rcx + rax + 1]            ; both fields' octets
    lea     rax, [rsi + rcx + 2]
    cmp     rax, r15
    ja      .decode
    lea     rax, [rdi + rcx + 2]
    cmp     rax, r13
    ja      .illegal
    rep     movsb
    ; the encoded block: rsi..r9 its extensions; r11 = the inner block's length field
    movzx   ecx, word [rsi]
    xchg    cl, ch
    add     rsi, 2
    lea     r9, [rsi + rcx]
    cmp     r9, r15
    ja      .decode
    mov     r11, rdi                        ; the inner's block length, written at the end
    add     rdi, 2
.extension:
    cmp     rsi, r9
    je      .extensions_done
    lea     rax, [rsi + 4]
    cmp     rax, r9
    ja      .decode
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    lea     rax, [rsi + rcx + 4]
    cmp     rax, r9
    ja      .decode                         ; an extension past the block
    cmp     word [rsi], 0x00FD              ; FD 00: ech_outer_extensions
    je      .outer
    lea     rcx, [rcx + 4]
    lea     rax, [rdi + rcx]
    cmp     rax, r13
    ja      .illegal
    rep     movsb                           ; an extension of the inner's own
    jmp     .extension
.outer:
    ; OuterExtensions<2..254>: a length octet, then 1 to 127 types
    lea     r8, [rsi + 4]                   ; its data
    lea     rax, [r8 + rcx]                 ; its end (the extension's)
    mov     [rsp - 8], rax                  ; (red zone: a leaf)
    test    ecx, ecx
    jz      .illegal
    movzx   edx, byte [r8]
    inc     edx
    cmp     edx, ecx
    jne     .illegal                        ; the list is not the extension's data whole
    dec     edx
    cmp     edx, 2
    jb      .illegal
    test    edx, 1
    jnz     .illegal
    inc     r8                              ; the first type
.reference:
    cmp     r8, [rsp - 8]
    je      .referenced
    movzx   eax, word [r8]                  ; (as it lies: compared as it lies)
    cmp     eax, 0x0DFE                     ; FE 0D: encrypted_client_hello cannot be referenced
    je      .illegal
    ; the outer's next extension of this type, from the cursor on
.find:
    cmp     rbx, rbp
    jae     .illegal                        ; missing, named twice, or out of order
    movzx   ecx, word [rbx + 2]
    xchg    cl, ch
    lea     rcx, [rcx + 4]
    cmp     [rbx], ax
    je      .found
    add     rbx, rcx
    jmp     .find
.found:
    lea     rdx, [rdi + rcx]
    cmp     rdx, r13
    ja      .illegal
    xchg    rsi, rbx
    rep     movsb                           ; the outer's extension, whole
    xchg    rsi, rbx                        ; (rbx: past it, the cursor)
    add     r8, 2
    jmp     .reference
.referenced:
    mov     rsi, [rsp - 8]
    jmp     .extension
.extensions_done:
    ; the padding: every octet after the block zero
    mov     rax, r9
.padding:
    cmp     rax, r15
    je      .padded
    cmp     byte [rax], 0
    jne     .illegal
    inc     rax
    jmp     .padding
.padded:
    ; the lengths: the block's, then the message's header (ClientHello, a uint24)
    mov     rax, rdi
    sub     rax, r11
    sub     rax, 2
    cmp     rax, 0xFFFF
    ja      .illegal                        ; (the room bounds it below 2^24; the block below 2^16)
    xchg    al, ah
    mov     [r11], ax
    mov     rax, rdi
    sub     rax, r12                        ; the message's octets
    lea     ecx, [rax - 4]
    bswap   ecx
    mov     cl, HTTPASM_TLS_CLIENT_HELLO
    mov     [r12], ecx
    jmp     .done
.decode:
    mov     rax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .done
.illegal:
    mov     rax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_open: rbx = the connection (a server's, its configuration's ECH keys checked by
;   init), rdi = the outer hello's encrypted_client_hello data (type outer: xc_ech checked its
;   syntax), esi = 0 for a first hello (each key whose config_id it names tried), 1 for a second
;   (the context the first set up, 7.1.1), rdx = the outer hello (the message, its header first),
;   rcx = its octets -> rax = EncodedClientHelloInner's octets in area B (the payload opened:
;   RFC 9849 7.1's SetupBaseR with info "tls ech" || 0 || ECHConfig, Open with the outer hello,
;   its payload zeroed, as AAD), or -1 for a first hello no key opens (ECH rejected: the outer
;   hello goes on), or minus an alert for a second: illegal_parameter for another cipher suite
;   or config_id than the first's or an enc not empty, decrypt_error when the payload does not
;   open. The outer hello's payload is zeroed while it serves as AAD, then put back. On a first
;   hello's success the connection keeps the config_id and the suite (.ech_config_id,
;   .ech_suite) and the context (for the second hello). Called from an aligned body; clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
EO_PARAMS       equ 0                       ; httpasm_hpke_params (136)
EO_CONFIG       equ 144                     ; ha_tls_ech_config_read's fields (EC_SIZE)
EO_DATA         equ EO_CONFIG + EC_SIZE     ; the extension's data
EO_HELLO        equ EO_DATA + 8             ; the outer hello, its octets
EO_HELLO_LENGTH equ EO_HELLO + 8
EO_PAYLOAD      equ EO_HELLO_LENGTH + 8     ; the payload in the hello, its octets
EO_PAYLOAD_LENGTH equ EO_PAYLOAD + 8
EO_ENC          equ EO_PAYLOAD_LENGTH + 8   ; enc, its octets
EO_ENC_LENGTH   equ EO_ENC + 8
EO_SUITE        equ EO_ENC_LENGTH + 8       ; kdf_id | aead_id << 16
EO_INDEX        equ EO_SUITE + 8            ; the key tried
EO_FRAME        equ (EO_INDEX + 8 + 15) / 16 * 16       ; (five pushes + this: rsp 16-aligned)

global ha_tls_ech_open:function hidden (ha_tls_ech_open.end - ha_tls_ech_open)
align 16
ha_tls_ech_open:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, EO_FRAME
    mov     [rsp + EO_DATA], rdi
    mov     [rsp + EO_HELLO], rdx
    mov     [rsp + EO_HELLO_LENGTH], rcx
    mov     r15d, esi                       ; 0 first, 1 second
    ; the extension's fields: kdf, aead, config_id, enc, payload (syntax checked by xc_ech)
    movzx   eax, word [rdi + 1]
    xchg    al, ah
    movzx   edx, word [rdi + 3]
    xchg    dl, dh
    shl     edx, 16
    or      eax, edx
    mov     [rsp + EO_SUITE], rax
    movzx   r14d, byte [rdi + 5]            ; config_id
    movzx   ecx, word [rdi + 6]
    xchg    cl, ch
    lea     rax, [rdi + 8]
    mov     [rsp + EO_ENC], rax
    mov     [rsp + EO_ENC_LENGTH], rcx
    lea     rax, [rdi + 8 + rcx]
    movzx   ecx, word [rax]
    xchg    cl, ch
    add     rax, 2
    mov     [rsp + EO_PAYLOAD], rax
    mov     [rsp + EO_PAYLOAD_LENGTH], rcx
    mov     r12, [rbx + httpasm_tls13_connection.ech]       ; the span
    test    r15d, r15d
    jnz     .second
    ; ---- a first hello: each key naming this config_id, in the configuration's order
    mov     qword [rsp + EO_INDEX], 0
.key:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rsp + EO_INDEX]
    cmp     rcx, [rax + httpasm_tls13_server_config.ech_key_count]
    jae     .rejected
    shl     rcx, 5                          ; (httpasm_tls_ech_key: 32 octets)
    add     rcx, [rax + httpasm_tls13_server_config.ech_keys]
    mov     r13, rcx                        ; this key
    lea     rdi, [rsp + EO_CONFIG]
    mov     rsi, [r13 + httpasm_tls_ech_key.config]
    mov     rdx, [r13 + httpasm_tls_ech_key.config_length]
    call    ha_tls_ech_config_read          ; (init read it whole and usable: it reads so again)
    cmp     [rsp + EO_CONFIG + EC_CONFIG_ID], r14d
    jne     .next_key
    ; the client's suite one this configuration lists (7.1: else the next candidate)
    mov     rsi, [rsp + EO_CONFIG + EC_SUITES]
    mov     rcx, [rsp + EO_CONFIG + EC_SUITE_COUNT]
    mov     rdi, [rsp + EO_DATA]
    mov     eax, [rdi + 1]                  ; kdf_id, aead_id as they lie
.listed:
    test    rcx, rcx
    jz      .next_key
    cmp     [rsi], eax
    je      .suite_listed
    add     rsi, 4
    dec     rcx
    jmp     .listed
.suite_listed:
    ; SetupBaseR(enc, skR, "tls ech" || 0 || ECHConfig): the info built in area A
    lea     rdi, [r12 + ES_A]
    mov     rax, 0x0068636520736C74         ; "tls ech" and its 0
    mov     [rdi], rax
    add     rdi, 8
    mov     rsi, [r13 + httpasm_tls_ech_key.config]
    mov     rcx, [r13 + httpasm_tls_ech_key.config_length]
    rep     movsb
    lea     rdi, [rsp + EO_PARAMS]
    xor     eax, eax
    mov     ecx, 136 / 8
    rep     stosq
    mov     eax, [rsp + EO_CONFIG + EC_KEM]
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.kem], ax
    mov     eax, [rsp + EO_SUITE]
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.kdf], ax
    shr     eax, 16
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.aead], ax
    lea     rax, [r12 + ES_A]
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.info], rax
    mov     rax, [r13 + httpasm_tls_ech_key.config_length]
    add     rax, 8
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.info_length], rax
    mov     rax, [r13 + httpasm_tls_ech_key.key]
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.key], rax
    mov     rax, [r13 + httpasm_tls_ech_key.key_length]
    mov     [rsp + EO_PARAMS + httpasm_hpke_params.key_length], rax
    lea     rdi, [r12 + ES_CONTEXT]
    lea     rsi, [rsp + EO_PARAMS]
    mov     rdx, [rsp + EO_ENC]
    mov     rcx, [rsp + EO_ENC_LENGTH]
    call    httpasm_hpke_setup_receiver
    test    eax, eax
    jnz     .next_key                       ; (an enc this key's KEM refuses: not ours)
    call    .open
    test    rax, rax
    jns     .opened
    lea     rdi, [r12 + ES_CONTEXT]
    call    httpasm_hpke_wipe
.next_key:
    inc     qword [rsp + EO_INDEX]
    jmp     .key
.opened:
    mov     [rbx + httpasm_tls13_connection.ech_config_id], r14b
    mov     ecx, [rsp + EO_SUITE]
    mov     [rbx + httpasm_tls13_connection.ech_suite], ecx
    jmp     .done
.rejected:
    mov     rax, -1
    jmp     .done
.second:
    ; ---- a second hello (7.1.1): the first's suite and config_id, enc empty, the kept context
    mov     eax, [rsp + EO_SUITE]
    cmp     eax, [rbx + httpasm_tls13_connection.ech_suite]
    jne     .illegal
    cmp     r14b, [rbx + httpasm_tls13_connection.ech_config_id]
    jne     .illegal
    cmp     qword [rsp + EO_ENC_LENGTH], 0
    jne     .illegal
    call    .open
    test    rax, rax
    jns     .done
    mov     rax, -HTTPASM_TLS_ALERT_DECRYPT_ERROR
    jmp     .done
.illegal:
    mov     rax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER
.done:
    add     rsp, EO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .open: Open of the payload with the span's context: the payload copied to area A, zeroed in
; the hello (the AAD: 5.2), opened into area B, put back -> rax = EncodedClientHelloInner's
; octets, or -1 (the tag failed; area B zeroed by the AEAD). Called from the body (rsp 8 below
; 16-aligned): realigned; the frame's fields then sit 16 octets up (the return address, the 8).
.open:
    sub     rsp, 8
    lea     rdi, [r12 + ES_A]
    mov     rsi, [rsp + 16 + EO_PAYLOAD]
    mov     rcx, [rsp + 16 + EO_PAYLOAD_LENGTH]
    rep     movsb
    mov     rdi, [rsp + 16 + EO_PAYLOAD]
    mov     rcx, [rsp + 16 + EO_PAYLOAD_LENGTH]
    xor     eax, eax
    rep     stosb
    lea     rdi, [r12 + ES_CONTEXT]         ; open(ctx, aad, n, ciphertext, n, out)
    mov     rsi, [rsp + 16 + EO_HELLO]
    add     rsi, 4                          ; (the AAD: the ClientHello without its header)
    mov     rdx, [rsp + 16 + EO_HELLO_LENGTH]
    sub     rdx, 4
    lea     rcx, [r12 + ES_A]
    mov     r8, [rsp + 16 + EO_PAYLOAD_LENGTH]
    mov     r9, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     r9, [r12 + ES_A + r9]           ; area B
    call    httpasm_hpke_open
    mov     r13, rax
    test    rax, rax
    js      .open_failed
    ; (public by design: EncodedClientHelloInner is the client's hello, which the server reads -
    ; its octets drive the decoding as any hello's do; the constant-time build marks them so, as
    ; it marks a record's plaintext once opened)
    mov     rcx, rax                        ; (the macro's length may not be rax: it takes rax)
    mov     r9, [rbx + httpasm_tls13_connection.ech_capacity]
    HA_DECLASSIFY_MEM r12 + ES_A + r9, rcx
.open_failed:
    mov     rdi, [rsp + 16 + EO_PAYLOAD]     ; the payload put back
    lea     rsi, [r12 + ES_A]
    mov     rcx, [rsp + 16 + EO_PAYLOAD_LENGTH]
    rep     movsb
    mov     rax, r13
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_confirm: rbx = the connection (.hash the handshake's), r9 = a transcript context
;   under .hash through the message before the one confirming (the connection's .transcript; or
;   a client's for its inner hello, after a retry its message_hash), rsi = the confirming message (a ServerHello with the last
;   8 octets of its random zeroed, or a HelloRetryRequest whose encrypted_client_hello carries 8
;   zeros: RFC 9849 7.2, 7.2.1), rdx = its octets, rcx = ClientHelloInner's random (the first
;   inner's after a retry), r8d = 1 for the HelloRetryRequest's label, rdi = out (8 octets) ->
;   out = HKDF-Expand-Label(HKDF-Extract(0, the random), "ech accept confirmation" or "hrr ech
;   accept confirmation", Hash(the transcript || the message), 8). The context is left as it
;   was: a copy of it takes the message. Nothing here is secret (the
;   messages and the random are public). Called from an aligned body; clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
EF_CONTEXT      equ 0                       ; the transcript's copy (a SHA-384/512 context, the larger)
EF_HASH         equ httpasm_sha512_ctx_size ; Hash(transcript || message) (48 at most)
EF_PRK          equ EF_HASH + 64            ; HKDF-Extract(0, random)
EF_OUT          equ EF_PRK + 64
EF_RANDOM       equ EF_OUT + 8
EF_HRR          equ EF_RANDOM + 8
EF_FRAME        equ (EF_HRR + 8 + 15) / 16 * 16       ; (entry 8 off, one push: aligned; this a multiple of 16)

section .rodata
ef_label:       db "ech accept confirmation"
EF_LABEL        equ $ - ef_label
ef_hrr_label:   db "hrr ech accept confirmation"
EF_HRR_LABEL    equ $ - ef_hrr_label
section .text

global ha_tls_ech_confirm:function hidden (ha_tls_ech_confirm.end - ha_tls_ech_confirm)
align 16
ha_tls_ech_confirm:
    push    r12
    sub     rsp, EF_FRAME
    mov     [rsp + EF_OUT], rdi
    mov     [rsp + EF_RANDOM], rcx
    mov     [rsp + EF_HRR], r8
    mov     r12, rsi                        ; the message
    mov     [rsp + EF_HASH], rdx            ; (its octets, until the hash takes the slot)
    ; the transcript's context copied, the message added to the copy, the copy finished
    lea     rdi, [rsp + EF_CONTEXT]
    mov     rsi, r9
    mov     ecx, httpasm_sha512_ctx_size / 8
    rep     movsq                           ; (a SHA-256 context is shorter: the extra octets idle)
    mov     rdx, [rsp + EF_HASH]
    lea     rdi, [rsp + EF_CONTEXT]
    mov     rsi, r12
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_sha256_update
    lea     rdi, [rsp + EF_CONTEXT]
    lea     rsi, [rsp + EF_HASH]
    call    httpasm_sha256_final
    jmp     .hashed
.sha384:
    call    httpasm_sha512_update           ; (SHA-384's: sha512's update)
    lea     rdi, [rsp + EF_CONTEXT]
    lea     rsi, [rsp + EF_HASH]
    call    httpasm_sha384_final
.hashed:
    ; PRK = HKDF-Extract(0, random): the random is the IKM, the salt Hash.length zeros (no salt)
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    xor     esi, esi
    xor     edx, edx
    mov     rcx, [rsp + EF_RANDOM]
    mov     r8d, 32
    lea     r9, [rsp + EF_PRK]
    call    httpasm_tls13_extract
    ; HKDF-Expand-Label(PRK, label, Hash(..), 8)
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rsp + EF_PRK]
    lea     rdx, [rel ef_label]
    mov     ecx, EF_LABEL
    cmp     dword [rsp + EF_HRR], 0
    je      .label
    lea     rdx, [rel ef_hrr_label]
    mov     ecx, EF_HRR_LABEL
.label:
    lea     r8, [rsp + EF_HASH]
    movzx   r9d, byte [rbx + httpasm_tls13_connection.hash_length]
    sub     rsp, 16                         ; the 7th and 8th arguments (alignment kept)
    mov     rax, [rsp + 16 + EF_OUT]
    mov     [rsp], rax
    mov     qword [rsp + 8], 8
    call    httpasm_tls13_expand_label
    add     rsp, 16
    add     rsp, EF_FRAME
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_choose: rdi = the EC_* fields' room, rsi = an ECHConfigList (its uint16 length first:
;   RFC 9849 4), rdx = its octets, rcx = the most octets a config may have (its HPKE info, "tls
;   ech" || 0 || ECHConfig, must fit a client's area E) -> rax = the first ECHConfig a client may
;   take, its fields filled (version 0xfe0d, a KEM and a suite of ours, a public_name 6.1.7 takes,
;   no mandatory extension we lack, within the bound: 4's and 6.1.7's ignore rules; the list is
;   the server's order of preference, 6.1); 0 when the list reads but holds none (6.1: the client
;   then sends GREASE); -1 when it does not read: under 6 octets (ECHConfigList<4..>), its length
;   not the rest, a config past it, or a 0xfe0d config whose contents do not read
;   (ha_tls_ech_config_read: a client cannot tell what such a list's server meant). The whole
;   list is read, the configs after the one taken too, so a list is refused or taken as a whole
;   whatever its order (BoringSSL and rustls refuse a malformed list so; M2 step 6f's tls_session
;   fuzzer found the choice made before the rest was read, a list with a broken last config
;   taken); the chosen config's fields are read again at the end, the later reads having written
;   theirs over them. Calls leaves: clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_tls_ech_choose:function hidden (ha_tls_ech_choose.end - ha_tls_ech_choose)
align 16
ha_tls_ech_choose:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    mov     r12, rdi                        ; the fields
    mov     rbp, rcx                        ; the bound
    lea     r14, [rsi + rdx]                ; the list's end
    cmp     rdx, 2 + 4
    jb      .bad
    movzx   eax, word [rsi]
    xchg    al, ah
    add     rax, 2
    cmp     rax, rdx
    jne     .bad                            ; the length not the rest
    lea     r13, [rsi + 2]                  ; the next config
    xor     ebx, ebx                        ; the config chosen (0: none yet)
.next:
    cmp     r13, r14
    je      .read_whole
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    sub     rdx, r13
    call    ha_tls_ech_config_read          ; (another version: framed only, EC_USABLE says so)
    test    eax, eax
    jnz     .bad
    mov     rax, r13                        ; this config
    add     r13, [r12 + EC_LENGTH]
    test    rbx, rbx
    jnz     .next                           ; one chosen already: the rest is only read
    cmp     dword [r12 + EC_USABLE], 0
    jne     .next                           ; one the client ignores (4, 4.2, 6.1, 6.1.7)
    cmp     [r12 + EC_LENGTH], rbp
    ja      .next                           ; past what area E holds: one we cannot use
    mov     rbx, rax                        ; the first we can use
    jmp     .next
.read_whole:
    test    rbx, rbx
    jz      .none
    ; the chosen config's fields again (it read before: 0 again, the same fields)
    mov     rdi, r12
    mov     rsi, rbx
    mov     rdx, r14
    sub     rdx, rbx
    call    ha_tls_ech_config_read
    mov     rax, rbx
    jmp     .done
.none:
    xor     eax, eax
    jmp     .done
.bad:
    mov     rax, -1
.done:
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_grease: rbx = a client connection sending GREASE ECH (TF_ECH_GREASE: its ECH span
;   keeps area O), rdi = where the extension goes in a hello being built, esi = 0 for a first hello,
;   1 for a second, rdx = a first's payload octets (ha_tls_client_hello's: the length a real
;   payload would have for a hello of its size) -> rax = past the extension, or
;   -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the random source fails. A first hello's (RFC 9849
;   6.2.1): encrypted_client_hello of type outer, HKDF-SHA256 with an AEAD drawn among RFC 9180's
;   three, AES-128-GCM, AES-256-GCM and ChaCha20Poly1305 (M2 step 6: 6.2.1's "The selection
;   SHOULD vary, so that all plausible configurations are exercised"; it was AES-128-GCM always),
;   a random config_id, enc the X25519 public key of a random scalar (a valid encapsulated key,
;   as 6.2.1 asks; the scalar wiped), a random payload; its data kept in area O (ES_FIRST its
;   octets). A second's: the first's, whole (6.2.1: copied). Draws (a first's): config_id and
;   the AEAD's selector (2), the scalar (32), the payload. Called from an aligned body; clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
EG_SCALAR       equ 0                       ; the throwaway scalar (32)
EG_CURSOR       equ 32                      ; the extension's start
EG_PAYLOAD      equ 40                      ; the payload's octets
EG_FRAME        equ 48                      ; (entry 8 off, one push: aligned; this a multiple of 16)

global ha_tls_ech_grease:function hidden (ha_tls_ech_grease.end - ha_tls_ech_grease)
align 16
ha_tls_ech_grease:
    push    r12
    sub     rsp, EG_FRAME
    mov     r12, [rbx + httpasm_tls13_connection.ech]       ; the span
    mov     word [rdi], 0x0DFE              ; fe 0d
    test    esi, esi
    jnz     .second
    mov     [rsp + EG_CURSOR], rdi
    mov     [rsp + EG_PAYLOAD], rdx
    lea     eax, [rdx + 1 + 2 + 2 + 1 + 2 + 32 + 2]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; the data's octets
    mov     byte [rdi + 4], 0               ; type outer
    mov     dword [rdi + 5], 0x01000100     ; kdf_id 00 01, aead_id 00 01 (its octet set below)
    add     rdi, 9
    mov     esi, 2
    call    ha_tls_draw                     ; config_id, then the AEAD's selector where enc's
    test    rax, rax                        ; length goes next
    jnz     .done
    mov     rdi, [rsp + EG_CURSOR]
    ; the AEAD: (selector * 3) >> 8 is 0, 1 or 2 near-evenly (86, 85, 85 of the 256), aead_id
    ; 1 + that (AES-128-GCM, AES-256-GCM, ChaCha20Poly1305); the payload's length is the same
    ; under each (a 16-octet tag)
    movzx   eax, byte [rdi + 10]
    lea     eax, [rax + rax * 2]
    shr     eax, 8
    inc     eax
    mov     [rdi + 8], al                   ; aead_id's low octet
    mov     word [rdi + 10], 0x2000         ; enc<0..2^16-1>: 32 octets (over the selector)
    lea     rdi, [rsp + EG_SCALAR]
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
    mov     rdi, [rsp + EG_CURSOR]
    add     rdi, 12
    lea     rsi, [rsp + EG_SCALAR]
    call    httpasm_x25519_public_key
    mov     rdi, [rsp + EG_CURSOR]
    mov     rax, [rsp + EG_PAYLOAD]
    xchg    al, ah
    mov     [rdi + 44], ax                  ; payload<1..2^16-1>
    add     rdi, 46
    mov     rsi, [rsp + EG_PAYLOAD]
    call    ha_tls_draw
    test    rax, rax
    jnz     .done
    ; kept for a second hello: the data, past its type and length
    mov     rsi, [rsp + EG_CURSOR]
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    mov     [r12 + ES_FIRST], rcx
    add     rsi, 4
    mov     rdi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rdi, [r12 + ES_AREAS + rdi * 2] ; area O
    rep     movsb
    mov     rax, [rsp + EG_CURSOR]
    movzx   ecx, word [rax + 2]
    xchg    cl, ch
    lea     rax, [rax + rcx + 4]
    jmp     .done
.second:
    mov     rcx, [r12 + ES_FIRST]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    mov     rsi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rsi, [r12 + ES_AREAS + rsi * 2]
    rep     movsb
    mov     rax, rdi
.done:
    ; the scalar wiped (the frame's one secret, though nobody could use it), rax kept
    mov     rdx, rax
    lea     rdi, [rsp + EG_SCALAR]
    xor     eax, eax
    mov     ecx, 32 / 8
    rep     stosq
    mov     rax, rdx
    add     rsp, EG_FRAME
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ech_outer: rbx = a client connection offering ECH (TF_ECH_OFFERED), esi = 0 for the first
;   hello, else a second (after a HelloRetryRequest); ClientHelloInner just built in area I
;   (ES_INNER its octets; ha_tls_client_hello's layout and order: server_name, our
;   encrypted_client_hello of type inner, supported_versions, supported_groups, key_share,
;   signature_algorithms, the others, early_data, pre_shared_key last) -> eax = 0 with
;   ClientHelloOuter queued (plaintext records of 2^14 octets: twice a large inner hello's
;   ticket - its own, and the GREASE one's - can pass one), or -HTTPASM_TLS_ALERT_INTERNAL_ERROR: the random
;   source failed, HPKE refused the config's key (client_init took a usable config: only a public
;   key that does not validate - a NIST point off its curve, an X25519/X448 key of small order -
;   gets here), or the output cannot hold the outer hello (the configuration's output_min holds
;   it: only a caller that left output untaken meets this).
;   ClientHelloOuter (RFC 9849 6.1): legacy_version 0x0303, the outer random (the first's drawn; a
;   second keeps it: a retry repeats its hello, RFC 8446 4.1.2), the inner's legacy_session_id
;   (6.1's MUST), cipher_suites and compression; server_name the config's public_name (6.1's
;   SHOULD); the inner's extensions in its order but its server_name, its encrypted_client_hello,
;   ALPN (10.5: the protocols are the real server's), early_data and pre_shared_key; early_data
;   again when the inner offers it (6.1's MUST); encrypted_client_hello of type outer; a GREASE
;   pre_shared_key last when the inner offers a PSK (6.1.2: an identity, an age and a binder of the
;   real ones' octets, drawn; psk_key_exchange_modes is among those copied, as 6.1 requires).
;   encrypted_client_hello: the suite and config_id client_init chose, enc (the first: SetupBaseS
;   to the config's key with info "tls ech" || 0 || ECHConfig, from area E; a second: empty,
;   6.1.5), the payload Seal(the outer hello but its header with the payload zeroed as AAD (5.2),
;   EncodedClientHelloInner) under the context the first set up (its sequence numbers each
;   seal). EncodedClientHelloInner (5.1): the inner hello's body with an empty legacy_session_id,
;   the run supported_versions .. signature_algorithms replaced by one ech_outer_extensions naming
;   them (the outer carries the four in the same order: 5.1's MUSTs), then 6.1.3's padding: the
;   server_name's max(0, M - D) (M + 9 without one), then to a multiple of 32; area E holds it and
;   the seal runs in place. A second hello after a retry that rejected ECH carries the first's
;   extension unchanged (area O) and seals nothing. Transcripts: the first outer hello into the
;   outer contexts (ES_OUTER256 and ES_OUTER384: the ServerHello's suite picks one if the server
;   rejects); a second into .transcript after a rejecting retry (the outer handshake), into none
;   after an accepting one (the inner's is the transcript's). The first's extension data kept in
;   area O. Draws: the first's outer random (32) and the HPKE ikm (Nsk), then the GREASE
;   pre_shared_key's identity with its age, and its binder. The ikm wiped. Called from an aligned
;   body; clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OB_PARAMS       equ 0                       ; httpasm_hpke_params (136)
OB_ENC          equ 136                     ; the first's enc (133 octets at most)
OB_IKM          equ 272                     ; its ikm (Nsk: 66 at most)
OB_MODE         equ 344                     ; 0 the first hello, else a second
OB_ENC_LENGTH   equ 352                     ; enc's octets (0: a second's)
OB_L            equ 360                     ; EncodedClientHelloInner's octets
OB_SIZE         equ 368                     ; the outer hello's octets (the message)
OB_PSK          equ 376                     ; the inner's pre_shared_key data, its octets (0: none)
OB_PSK_LENGTH   equ 384
OB_EARLY        equ 392                     ; 1 when the inner offers early_data
OB_EXTENSIONS   equ 400                     ; the inner's extensions, their end
OB_END          equ 408
OB_ECH          equ 416                     ; the outer's encrypted_client_hello data, its octets
OB_ECH_LENGTH   equ 424
OB_CURSOR       equ 432                     ; (.grease_psk's cursor over its draws)
OB_FRAME        equ 448                     ; (entry 8 off, five pushes: aligned; a multiple of 16)

global ha_tls_ech_outer:function hidden (ha_tls_ech_outer.end - ha_tls_ech_outer)
align 16
ha_tls_ech_outer:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, OB_FRAME
    mov     [rsp + OB_MODE], rsi
    xor     eax, eax
    mov     [rsp + OB_ENC_LENGTH], rax
    mov     [rsp + OB_L], rax
    mov     [rsp + OB_PSK], rax
    mov     [rsp + OB_PSK_LENGTH], rax
    mov     [rsp + OB_EARLY], rax
    mov     r12, [rbx + httpasm_tls13_connection.ech]       ; the span
    lea     r13, [r12 + ES_AREAS]                           ; ClientHelloInner (area I)
    ; the inner's extensions: past its header, legacy_version, random, the session id, the suites
    ; and the compression methods (our own hello: no field needs checking)
    movzx   eax, byte [r13 + 4 + 2 + 32]
    lea     rsi, [r13 + 4 + 2 + 32 + 1 + rax]
    movzx   eax, word [rsi]
    xchg    al, ah
    lea     rsi, [rsi + rax + 2]
    movzx   eax, byte [rsi]
    lea     rsi, [rsi + rax + 1]
    movzx   eax, word [rsi]
    xchg    al, ah
    add     rsi, 2
    mov     [rsp + OB_EXTENSIONS], rsi
    add     rax, rsi
    mov     [rsp + OB_END], rax
    ; the inner's early_data and pre_shared_key (the outer's follow them)
.scan:
    cmp     rsi, [rsp + OB_END]
    jae     .scanned
    movzx   eax, word [rsi]                 ; (types as they lie: big-endian octets)
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    cmp     eax, 0x2A00                     ; 00 2a: early_data
    jne     .scan_psk
    mov     qword [rsp + OB_EARLY], 1
.scan_psk:
    cmp     eax, 0x2900                     ; 00 29: pre_shared_key
    jne     .scan_next
    lea     rax, [rsi + 4]
    mov     [rsp + OB_PSK], rax
    mov     [rsp + OB_PSK_LENGTH], rcx
.scan_next:
    lea     rsi, [rsi + rcx + 4]
    jmp     .scan
.scanned:
    ; ---- the encrypted_client_hello's data: after a rejecting retry the first's (area O);
    ; otherwise sealed - the first hello sets the context up
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jnz     .copied
    cmp     qword [rsp + OB_MODE], 0
    jne     .encode
    lea     rdi, [r12 + ES_RANDOM]          ; the outer random
    mov     esi, 32
    call    ha_tls_draw
    test    rax, rax
    jnz     .internal
    HA_DECLASSIFY_MEM r12 + ES_RANDOM, 32   ; (public: it goes out in the outer hello)
    movzx   eax, word [r12 + ES_KEM]
    call    ha_tls_ech_nsk                  ; (a usable config's KEM: one we have)
    mov     [rsp + OB_ENC_LENGTH], rax      ; (the ikm's octets for now)
    lea     rdi, [rsp + OB_IKM]
    mov     rsi, rax
    call    ha_tls_draw
    test    rax, rax
    jnz     .internal
    ; SetupBaseS(pkR, "tls ech" || 0 || ECHConfig) (6.1), both from area E (client_init's copy)
    lea     rdi, [rsp + OB_PARAMS]
    xor     eax, eax
    mov     ecx, 136 / 8
    rep     stosq
    movzx   eax, word [r12 + ES_KEM]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.kem], ax
    mov     eax, [rbx + httpasm_tls13_connection.ech_suite]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.kdf], ax
    shr     eax, 16
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.aead], ax
    mov     rcx, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rax, [r12 + ES_AREAS + rcx]     ; area E
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.info], rax
    mov     rdx, [r12 + ES_INFO]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.info_length], rdx
    add     rax, [r12 + ES_KEY]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.peer], rax
    mov     rax, [r12 + ES_KEY_LENGTH]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.peer_length], rax
    lea     rax, [rsp + OB_IKM]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.ikm], rax
    mov     rax, [rsp + OB_ENC_LENGTH]
    mov     [rsp + OB_PARAMS + httpasm_hpke_params.ikm_length], rax
    lea     rdi, [r12 + ES_CONTEXT]
    lea     rsi, [rsp + OB_PARAMS]
    lea     rdx, [rsp + OB_ENC]
    mov     ecx, 136
    call    httpasm_hpke_setup_sender
    test    rax, rax
    js      .internal                       ; (the config's key does not validate)
    mov     [rsp + OB_ENC_LENGTH], rax
.encode:
    call    .encode_inner                   ; -> rax = L, area E (the info no longer needed)
    mov     [rsp + OB_L], rax
    mov     rcx, [rsp + OB_ENC_LENGTH]
    lea     rax, [rax + rcx + 1 + 2 + 2 + 1 + 2 + 2 + 16]   ; type .. enc, payload<..> (L + 16)
    mov     [rsp + OB_ECH_LENGTH], rax
    jmp     .measure
.copied:
    mov     rax, [r12 + ES_FIRST]
    mov     [rsp + OB_ECH_LENGTH], rax
.measure:
    ; ---- the outer hello's octets: its fixed part (the inner's, to its extensions' length:
    ; the same session id and suites), server_name, the extensions copied, early_data, ours, the
    ; GREASE pre_shared_key
    mov     rax, [rsp + OB_EXTENSIONS]
    sub     rax, r13
    movzx   ecx, byte [r12 + ES_NAME]
    lea     rax, [rax + rcx + 9]
    mov     rsi, [rsp + OB_EXTENSIONS]
.measure_next:
    cmp     rsi, [rsp + OB_END]
    jae     .measured
    movzx   edx, word [rsi]
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    add     ecx, 4
    add     rsi, rcx
    call    .outer_skips                    ; ZF: one the outer does not copy
    jz      .measure_next
    add     rax, rcx
    jmp     .measure_next
.measured:
    mov     rcx, [rsp + OB_EARLY]
    lea     rax, [rax + rcx * 4]            ; early_data: 4 octets
    add     rax, [rsp + OB_ECH_LENGTH]
    add     rax, 4
    mov     rcx, [rsp + OB_PSK_LENGTH]
    test    rcx, rcx
    jz      .psk_measured
    lea     rax, [rax + rcx + 4]
.psk_measured:
    mov     [rsp + OB_SIZE], rax
    xor     edx, edx                        ; (the alert reserve stays)
    call    ha_tls_out_free
    mov     rdx, [rsp + OB_SIZE]
    lea     rcx, [rdx + HTTPASM_TLS_PLAINTEXT_MAX - 1]
    shr     rcx, 14                         ; its records (2^14 octets each: ha_tls_out_split)
    lea     rcx, [rcx + rcx * 4]
    add     rcx, rdx
    cmp     rax, rcx
    jb      .internal
    ; ---- written where its record's content goes
    mov     rbp, [rbx + httpasm_tls13_connection.output]
    add     rbp, [rbx + httpasm_tls13_connection.output_end]
    add     rbp, HTTPASM_TLS_RECORD_HEADER
    mov     rax, [rsp + OB_SIZE]
    lea     eax, [rax - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_CLIENT_HELLO
    mov     [rbp], eax                      ; type, uint24 length
    mov     word [rbp + 4], 0x0303          ; legacy_version
    lea     rdi, [rbp + 6]
    lea     rsi, [r12 + ES_RANDOM]
    mov     ecx, 32 / 8
    rep     movsq                           ; random: the outer's (6.1: never the inner's)
    lea     rsi, [r13 + 4 + 2 + 32]         ; legacy_session_id .. compression: the inner's
    mov     rcx, [rsp + OB_EXTENSIONS]
    sub     rcx, rsi
    sub     rcx, 2
    rep     movsb
    mov     r14, rdi                        ; the extensions' length, set at the end
    add     rdi, 2
    ; server_name: one host_name, the config's public_name
    movzx   ecx, byte [r12 + ES_NAME]
    mov     word [rdi], 0
    lea     eax, [rcx + 5]
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    lea     eax, [rcx + 3]
    xchg    al, ah
    mov     [rdi + 4], ax                   ; ServerNameList's
    mov     byte [rdi + 6], 0               ; host_name
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 7], ax                   ; HostName's
    add     rdi, 9
    lea     rsi, [r12 + ES_NAME + 1]
    rep     movsb
    ; the inner's other extensions, in its order (the compressed run among them: 5.1's order)
    mov     r15, [rsp + OB_EXTENSIONS]
.copy_next:
    cmp     r15, [rsp + OB_END]
    jae     .copied_all
    movzx   edx, word [r15]
    movzx   ecx, word [r15 + 2]
    xchg    cl, ch
    add     ecx, 4
    mov     rsi, r15
    add     r15, rcx
    call    .outer_skips
    jz      .copy_next
    rep     movsb
    jmp     .copy_next
.copied_all:
    cmp     qword [rsp + OB_EARLY], 0
    je      .ech
    mov     dword [rdi], 0x00002A00         ; early_data: 00 2a 00 00
    add     rdi, 4
.ech:
    ; encrypted_client_hello: the first's again after a rejecting retry, else ours with the
    ; payload zeroed (the AAD's, 5.2)
    mov     word [rdi], 0x0DFE              ; fe 0d
    mov     rcx, [rsp + OB_ECH_LENGTH]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    mov     [rsp + OB_ECH], rdi
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jz      .ech_fresh
    mov     rsi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rsi, [r12 + ES_AREAS + rsi * 2] ; area O
    rep     movsb
    jmp     .ech_written
.ech_fresh:
    mov     byte [rdi], 0                   ; type outer
    mov     eax, [rbx + httpasm_tls13_connection.ech_suite]
    xchg    al, ah
    mov     [rdi + 1], ax                   ; kdf_id
    shr     eax, 16
    xchg    al, ah
    mov     [rdi + 3], ax                   ; aead_id
    mov     al, [rbx + httpasm_tls13_connection.ech_config_id]
    mov     [rdi + 5], al
    mov     rcx, [rsp + OB_ENC_LENGTH]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 6], ax
    add     rdi, 8
    lea     rsi, [rsp + OB_ENC]
    rep     movsb                           ; enc (a second's: empty)
    mov     rcx, [rsp + OB_L]
    add     rcx, 16
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    xor     eax, eax
    rep     stosb                           ; the payload's place, zeros
.ech_written:
    ; a GREASE pre_shared_key, last (6.1.2), when the inner offers a PSK
    cmp     qword [rsp + OB_PSK_LENGTH], 0
    je      .written
    call    .grease_psk                     ; -> rdi past it, rax 0 or minus an alert
    test    rax, rax
    jnz     .internal
.written:
    mov     rax, rdi
    sub     rax, r14
    sub     eax, 2
    xchg    al, ah
    mov     [r14], ax                       ; the extensions' octets
    ; ---- sealed (5.2): Seal(the hello but its header, EncodedClientHelloInner) in area E, in
    ; place, then into the payload's place (the extension data's last octets)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jnz     .sealed
    lea     rdi, [r12 + ES_CONTEXT]         ; seal(ctx, aad, n, plaintext, n, out)
    lea     rsi, [rbp + 4]
    mov     rdx, [rsp + OB_SIZE]
    sub     rdx, 4
    mov     rcx, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rcx, [r12 + ES_AREAS + rcx]
    mov     r8, [rsp + OB_L]
    mov     r9, rcx
    call    httpasm_hpke_seal
    test    rax, rax
    js      .internal                       ; (never: a sender's context, a message in bounds)
    mov     rdi, [rsp + OB_ECH]
    add     rdi, [rsp + OB_ECH_LENGTH]
    sub     rdi, rax
    mov     rcx, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rsi, [r12 + ES_AREAS + rcx]
    mov     rcx, rax
    rep     movsb
.sealed:
    ; the first's extension kept in area O (a second after a rejecting retry repeats it)
    cmp     qword [rsp + OB_MODE], 0
    jne     .kept
    mov     rcx, [rsp + OB_ECH_LENGTH]
    mov     [r12 + ES_FIRST], rcx
    mov     rsi, [rsp + OB_ECH]
    mov     rdi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rdi, [r12 + ES_AREAS + rdi * 2]
    rep     movsb
.kept:
    mov     r14, [rsp + OB_SIZE]
    HA_DECLASSIFY_MEM rbp, r14              ; (public by design: the message we send)
    ; ---- transcripts
    cmp     qword [rsp + OB_MODE], 0
    jne     .second_transcript
    lea     rdi, [r12 + ES_OUTER256]        ; the first: both hashes, until the suite is known
    call    httpasm_sha256_init
    lea     rdi, [r12 + ES_OUTER384]
    call    httpasm_sha384_init
    lea     rdi, [r12 + ES_OUTER256]
    mov     rsi, rbp
    mov     rdx, r14
    call    httpasm_sha256_update
    lea     rdi, [r12 + ES_OUTER384]
    mov     rsi, rbp
    mov     rdx, r14
    call    httpasm_sha512_update           ; (SHA-384's update is SHA-512's)
    jmp     .queue
.second_transcript:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jz      .queue                          ; accepted: the inner hello is the transcript's
    mov     rsi, rbp
    mov     rdx, r14
    call    ha_tls_transcript_add
.queue:
    mov     rdx, rbp
    mov     rcx, r14
    call    ha_tls_out_split                ; (in place: a record per 2^14 octets, queued)
    jmp     .done
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    ; the ikm wiped (the frame's one secret), eax kept
    mov     edx, eax
    lea     rdi, [rsp + OB_IKM]
    xor     eax, eax
    mov     ecx, 72 / 8
    rep     stosq
    mov     eax, edx
    add     rsp, OB_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; .outer_skips: edx = an extension type as it lies (big-endian octets) -> ZF set when the outer
; hello does not copy it from the inner: server_name, encrypted_client_hello (both its own),
; ALPN (sensitive: 10.5), pre_shared_key and early_data (its own, after ours). (M4 step 3) A QUIC
; connection's outer hello keeps ALPN: a QUIC server answering the outer hello - ECH rejected -
; requires a protocol (RFC 9001 8.1), and a QUIC application's (h3) is the same for every server
; it reaches, so it says nothing of the inner one (RFC 9849 10.5: values independent of the true
; server MAY go in the outer hello); the transport parameters are copied as any other extension.
; A leaf: flags only.
.outer_skips:
    test    edx, edx                        ; 00 00: server_name
    jz      .skip_known
    cmp     edx, 0x0DFE                     ; fe 0d
    je      .skip_known
    cmp     edx, 0x1000                     ; 00 10: ALPN
    jne     .not_protocols
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0   ; ZF: skipped on TCP, kept on QUIC
    ret
.not_protocols:
    cmp     edx, 0x2900                     ; 00 29: pre_shared_key
    je      .skip_known
    cmp     edx, 0x2A00                     ; 00 2a: early_data
.skip_known:
    ret

; .encode_inner: EncodedClientHelloInner (5.1) from ClientHelloInner (r13) into area E -> rax = its
; octets: legacy_version and random as they are, an empty legacy_session_id, the suites and
; compression as they are, the extensions with the run supported_versions, supported_groups,
; key_share, signature_algorithms (consecutive in our inner hello) replaced where it begins by
; ech_outer_extensions naming them, then 6.1.3's padding. Called from the body: the frame's
; fields 8 up. A leaf: clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.encode_inner:
    mov     rdi, [rbx + httpasm_tls13_connection.ech_capacity]
    lea     rdi, [r12 + ES_AREAS + rdi]     ; area E
    mov     r8, rdi                         ; its start
    lea     rsi, [r13 + 4]
    movsw                                   ; legacy_version
    mov     ecx, 32 / 8
    rep     movsq                           ; random
    mov     byte [rdi], 0                   ; legacy_session_id: empty (5.1)
    inc     rdi
    movzx   ecx, byte [rsi]
    lea     rsi, [rsi + rcx + 1]            ; past the inner's
    mov     rcx, [rsp + 8 + OB_EXTENSIONS]
    sub     rcx, rsi
    sub     rcx, 2
    rep     movsb                           ; cipher_suites, compression
    mov     r10, rdi                        ; the extensions' length
    add     rdi, 2
    mov     rsi, [rsp + 8 + OB_EXTENSIONS]
    xor     r11d, r11d                      ; the run's extensions still to pass
.enc_next:
    cmp     rsi, [rsp + 8 + OB_END]
    jae     .enc_block
    movzx   eax, word [rsi]
    movzx   ecx, word [rsi + 2]
    xchg    cl, ch
    add     ecx, 4
    test    r11d, r11d
    jz      .enc_take
    dec     r11d
    add     rsi, rcx                        ; (referenced: the outer carries it)
    jmp     .enc_next
.enc_take:
    cmp     eax, 0x2B00                     ; 00 2b: supported_versions, the run's first
    jne     .enc_copy
    mov     dword [rdi], 0x090000FD         ; fd 00 00 09: ech_outer_extensions
    mov     byte [rdi + 4], 8               ; OuterExtensions: four types
    mov     rax, 0x0D0033000A002B00         ; 00 2b, 00 0a, 00 33, 00 0d
    mov     [rdi + 5], rax
    add     rdi, 13
    add     rsi, rcx
    mov     r11d, 3
    jmp     .enc_next
.enc_copy:
    rep     movsb
    jmp     .enc_next
.enc_block:
    mov     rax, rdi
    sub     rax, r10
    sub     eax, 2
    xchg    al, ah
    mov     [r10], ax
    ; the padding (6.1.3): max(0, M - D) for a server_name of D octets (M + 9 without one), then
    ; up to a multiple of 32
    movzx   eax, byte [r12 + ES_MAX_NAME]
    movzx   ecx, byte [rbx + httpasm_tls13_connection.server_name]
    test    ecx, ecx
    jz      .enc_unnamed
    sub     eax, ecx
    jae     .enc_padded
    xor     eax, eax                        ; a name longer than M: none
    jmp     .enc_padded
.enc_unnamed:
    add     eax, 9
.enc_padded:
    mov     rcx, rdi
    sub     rcx, r8
    add     rcx, rax                        ; the octets with the name's padding
    dec     rcx
    and     ecx, 31
    neg     ecx
    lea     ecx, [rcx + rax + 31]           ; the padding's octets (32 - 1 - (n - 1) mod 32 more)
    xor     eax, eax
    rep     stosb
    mov     rax, rdi
    sub     rax, r8
    ret

; .grease_psk: rdi = where the outer's pre_shared_key goes -> rdi past it, rax = 0, or minus an
; alert (the random source failed): the inner's OfferedPsks copied whole, then its identity with
; its obfuscated_ticket_age and its binder drawn over (our inner hello offers one of each: 6.1.2's
; "a random identity of the same length, a random age, a random binder of the same length").
; Called from the body: realigned for the draws, the frame's fields 16 up.
.grease_psk:
    sub     rsp, 8
    mov     word [rdi], 0x2900              ; 00 29
    mov     rcx, [rsp + 16 + OB_PSK_LENGTH]
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax
    add     rdi, 4
    mov     r15, rdi                        ; OfferedPsks
    mov     rsi, [rsp + 16 + OB_PSK]
    rep     movsb
    mov     [rsp + 16 + OB_CURSOR], rdi
    movzx   esi, word [r15 + 2]             ; the identity's octets
    rol     si, 8
    add     esi, 4                          ; with its age, which follows it
    lea     rdi, [r15 + 4]
    call    ha_tls_draw
    test    rax, rax
    jnz     .grease_psk_done
    movzx   eax, word [r15]                 ; identities' octets
    rol     ax, 8
    lea     rdi, [r15 + 2 + rax + 2 + 1]    ; the binder, past binders' length and its own
    movzx   esi, byte [rdi - 1]
    call    ha_tls_draw
    mov     rdi, [rsp + 16 + OB_CURSOR]
.grease_psk_done:
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_ech(const httpasm_tls13_connection *c, const uint8_t **retry, size_t *length)
;   The connection's ECH (4f5): -1 undecided (a client before the server's first answer, a server
;   before a ClientHello; a failure that came first), HTTPASM_TLS_ECH_NONE, _ACCEPTED or
;   _REJECTED (.ech_state - 1). A rejected client's *retry and *length: the server's retry
;   configs (an ECHConfigList) kept in the ECH span's area I, once its outer handshake completed
;   (the server's Finished verified: RFC 9849 6.1.6-1, a failed handshake's are not to be used);
;   NULL and 0 when it sent none or failed first; anything else NULL and 0. retry and length may be NULL. A leaf: rax, rcx, r8.
; -----------------------------------------------------------------------------
global httpasm_tls13_ech:function (httpasm_tls13_ech.end - httpasm_tls13_ech)
align 16
httpasm_tls13_ech:
    movzx   eax, byte [rdi + httpasm_tls13_connection.ech_state]
    dec     eax                             ; 0 (undecided) -> -1
    xor     ecx, ecx
    xor     r8d, r8d
    cmp     eax, HTTPASM_TLS_ECH_REJECTED
    jne     .give
    test    dword [rdi + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .give
    mov     r8, [rdi + httpasm_tls13_connection.ech_retry_length]
    test    r8, r8
    jz      .give
    mov     rcx, [rdi + httpasm_tls13_connection.ech]
    add     rcx, ES_AREAS
.give:
    test    rsi, rsi
    jz      .length
    mov     [rsi], rcx
.length:
    test    rdx, rdx
    jz      .done
    mov     [rdx], r8
.done:
    ret
.end:
