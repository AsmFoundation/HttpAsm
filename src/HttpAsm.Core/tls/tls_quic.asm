; =============================================================================
; tls/tls_quic.asm - TLS 1.3's QUIC mode (M4 step 3; RFC 9001 4, 8): what QUIC needs from the
; engine beyond the record calls - its handshake bytes level by level, the secrets each level
; opens, the transport parameters both ways. The engine and the roles keep their code: the few
; routines QUIC changes test the connection's QUIC span (.quic) - tls/engine.asm's output
; routines queue chunks of handshake octets by level instead of records and drop alerts,
; ha_tls_set_read / _set_write keep secrets instead of making record keys, and
; httpasm_tls13_quic_receive (tls/engine.asm: it shares httpasm_tls13_receive's body) takes CRYPTO
; data by level; the roles (tls/server.asm, tls/client.asm) send and read the transport
; parameters and leave out what QUIC removes (RFC 9001 8.3, 8.4: change_cipher_spec, the
; middlebox session id, EndOfEarlyData; 6: KeyUpdate). Here:
;   ha_tls_quic_params_put   our quic_transport_parameters extension into a hello or EE
;   ha_tls_quic_params_take  the peer's, copied into the span
;   httpasm_tls13_quic_output, _output_done   our handshake bytes, a level's chunk at a time
;   httpasm_tls13_quic_secret, _discard       a level's secrets, and their end (RFC 9001 4.9)
;   httpasm_tls13_quic_params                 the peer's transport parameters
; (httpasm_tls13_quic_server_init and _client_init are the roles': tls/server.asm, client.asm.)
;
; The chunks (tls/engine.inc's TE_QUIC_CHUNK): each queued "record" is a 5-octet header - the
; level where a record's type goes, 0x0303, the octets big-endian - then its handshake octets,
; unprotected. The caller copies each into its CRYPTO stream of that level (QUIC must keep CRYPTO
; data until it is acknowledged anyway: RFC 9000 13.3), so a chunk taken is gone from here.
;
; Constant time: the secrets are copied whole with no branch on them (the slot and its length
; are the level's and the suite's, both public); nothing else here is secret - the transport
; parameters travel in the hellos.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

section .text

; -----------------------------------------------------------------------------
; ha_tls_quic_params_put: rbx = a QUIC connection, rdi = where an extension goes -> rdi past our
;   quic_transport_parameters extension (RFC 9001 8.2: type 0x0039, its octets, then the
;   parameters as httpasm_tls13_quic_*_init was given them - RFC 9000 18's encoding is the
;   caller's; TLS carries them opaque). The caller counted 4 + QS_PARAMS_LENGTH octets of room
;   (init held the parameters to HTTPASM_TLS_QUIC_PARAMS_MAX, which configurations count in
;   output_min and max_message). A leaf: clobbers rax, rcx, rsi.
; -----------------------------------------------------------------------------
global ha_tls_quic_params_put:function hidden (ha_tls_quic_params_put.end - ha_tls_quic_params_put)
align 16
ha_tls_quic_params_put:
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    mov     rcx, [rax + QS_PARAMS_LENGTH]
    mov     rsi, [rax + QS_PARAMS]
    mov     word [rdi], 0x3900              ; 00 39
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi + 2], ax                   ; extension_data's octets
    add     rdi, 4
    rep     movsb                           ; the parameters (none: nothing)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_quic_params_take: rbx = a QUIC connection, rsi = the peer's quic_transport_parameters
;   extension_data (inside its ClientHello or EncryptedExtensions: valid while that message is),
;   edx = its octets -> eax = 0 with them copied into the span (QS_PEER, QS_PEER_LENGTH; QF_PEER
;   set: httpasm_tls13_quic_params answers them from now on, whatever the reassembly span holds
;   next), or -TE_QUIC_PARAMETERS when they pass HTTPASM_TLS_QUIC_PARAMS_MAX - our room, not
;   RFC 9000's bound (it has none), answered with TRANSPORT_PARAMETER_ERROR as parameters this
;   endpoint cannot take. A second hello's (after a HelloRetryRequest) replaces the first's:
;   the hello the ServerHello answers is the one whose parameters stand. A leaf: clobbers rax,
;   rcx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_tls_quic_params_take:function hidden (ha_tls_quic_params_take.end - ha_tls_quic_params_take)
align 16
ha_tls_quic_params_take:
    mov     eax, -TE_QUIC_PARAMETERS
    cmp     edx, HTTPASM_TLS_QUIC_PARAMS_MAX
    ja      .done
    mov     rdi, [rbx + httpasm_tls13_connection.quic]
    mov     [rdi + QS_PEER_LENGTH], rdx
    or      byte [rdi + QS_FLAGS], QF_PEER
    add     rdi, QS_PEER
    mov     ecx, edx
    rep     movsb
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_tls13_quic_output(const httpasm_tls13_connection *c, int *level,
;                                  const uint8_t **out)
;   Our next handshake octets to send (RFC 9001 4.1.3): the first queued chunk's - *level its
;   encryption level (HTTPASM_QUIC_*), *out its octets - and their count. 0 when nothing is
;   queued, or on a record connection (its output is records: httpasm_tls13_output's); *level is
;   then -1 and *out NULL. They stay until httpasm_tls13_quic_output_done takes them; the next
;   call answers the same chunk. Chunks come in the order the handshake made them, the levels
;   never going back down within a flight (a server's: Initial, then Handshake). A leaf:
;   clobbers rax, rcx, r8.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_output:function (httpasm_tls13_quic_output.end - httpasm_tls13_quic_output)
align 16
httpasm_tls13_quic_output:
    mov     dword [rsi], -1
    mov     qword [rdx], 0
    xor     eax, eax
    cmp     qword [rdi + httpasm_tls13_connection.quic], 0
    je      .done
    mov     rcx, [rdi + httpasm_tls13_connection.output_end]
    cmp     rcx, [rdi + httpasm_tls13_connection.output_start]
    je      .done                           ; nothing queued
    mov     r8, [rdi + httpasm_tls13_connection.output]
    add     r8, [rdi + httpasm_tls13_connection.output_start]
    movzx   ecx, byte [r8]
    mov     [rsi], ecx                      ; the level
    movzx   eax, word [r8 + 3]
    xchg    al, ah                          ; the chunk's octets
    add     r8, HTTPASM_TLS_RECORD_HEADER
    mov     [rdx], r8
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_tls13_quic_output_done(httpasm_tls13_connection *c, size_t n)
;   Takes n octets off the front of the first queued chunk (what httpasm_tls13_quic_output
;   answered: n beyond its count takes it whole and no more). A chunk taken whole is gone; part
;   of one leaves the rest as a chunk of its own, its header moved up over the octets taken (the
;   rest stays where it is). Everything taken, the output starts over at its front. Nothing on a
;   record connection, or with nothing queued. A leaf: clobbers rax, rcx, rdx, rsi, r8.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_output_done:function (httpasm_tls13_quic_output_done.end - httpasm_tls13_quic_output_done)
align 16
httpasm_tls13_quic_output_done:
    cmp     qword [rdi + httpasm_tls13_connection.quic], 0
    je      .done
    mov     rcx, [rdi + httpasm_tls13_connection.output_start]
    cmp     rcx, [rdi + httpasm_tls13_connection.output_end]
    je      .done                           ; nothing queued
    mov     r8, [rdi + httpasm_tls13_connection.output]
    add     r8, rcx                         ; the chunk's header
    movzx   edx, word [r8 + 3]
    xchg    dl, dh                          ; its octets
    cmp     rsi, rdx
    jae     .whole
    ; part of it: a header for the rest, n octets up (it covers octets already taken: the old
    ; header's, or the content's first ones), the level and the count read before it is written
    movzx   eax, byte [r8]
    sub     edx, esi                        ; what is left
    add     r8, rsi
    mov     [r8], al
    mov     word [r8 + 1], 0x0303
    xchg    dl, dh
    mov     [r8 + 3], dx
    add     [rdi + httpasm_tls13_connection.output_start], rsi
    ret
.whole:
    lea     rax, [rcx + rdx + HTTPASM_TLS_RECORD_HEADER]
    mov     [rdi + httpasm_tls13_connection.output_start], rax
    cmp     rax, [rdi + httpasm_tls13_connection.output_end]
    jne     .done
    xor     eax, eax                        ; all taken: the span starts over at its front
    mov     [rdi + httpasm_tls13_connection.output_start], rax
    mov     [rdi + httpasm_tls13_connection.output_end], rax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_quic_secret(const httpasm_tls13_connection *c, int level, int write,
;                               uint8_t secret[48], uint32_t *suite)
;   A level's secret (RFC 9001 4.1.4: "a secret, an AEAD function, a KDF"): `level`
;   HTTPASM_QUIC_EARLY, _HANDSHAKE or _APPLICATION, `write` 0 for the peer's (to remove its
;   packet protection), 1 for ours. When the handshake made it, secret gets it (48 octets
;   written, its own count first: 32 under a SHA-256 suite, 48 under SHA-384) and *suite its
;   cipher suite (the AEAD and KDF: TLS_AES_128_GCM_SHA256, ...; suite may be NULL) - what
;   httpasm_quic_key_init takes with the connection's QUIC version. Returns the secret's
;   octets, 0 when the level's secret is not there (not made yet, discarded, or the connection
;   failed: secrets are forgotten then), or -1 for a level or direction out of range or a record
;   connection (secret and *suite untouched then). The Initial level's secrets are not TLS's
;   (httpasm_quic_initial_secrets: from the client's first DCID). Footgun: the 1-RTT secrets are
;   what QUIC's key updates derive from (httpasm_quic_key_update) - take them before
;   httpasm_tls13_quic_discard, and keep them as secret as the keys. A leaf: clobbers rax, rcx,
;   rsi, rdi, r9, r10.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_secret:function (httpasm_tls13_quic_secret.end - httpasm_tls13_quic_secret)
align 16
httpasm_tls13_quic_secret:
    mov     r9, [rdi + httpasm_tls13_connection.quic]
    mov     eax, -1
    test    r9, r9
    jz      .done
    lea     r10d, [rsi - 1]                 ; the level less one: 0 to 2
    cmp     r10d, 2
    ja      .done
    cmp     edx, 1
    ja      .done
    lea     r10d, [r10 * 2 + rdx]           ; the slot's index
    xor     eax, eax
    bt      dword [r9 + QS_HAVE], r10d      ; (QS_HAVE's byte, and the three past it: bits 0-5
    jnc     .done                           ;  alone are read)
    movzx   eax, word [r9 + QS_SUITES + r10 * 2]
    test    r8, r8
    jz      .suite_given
    mov     [r8], eax
.suite_given:
    imul    esi, r10d, 48
    lea     rsi, [r9 + QS_SECRETS + rsi]
    mov     rdi, rcx
    mov     ecx, 48
    rep     movsb
    cmp     eax, HTTPASM_TLS_AES_256_GCM_SHA384
    mov     eax, 32
    mov     ecx, 48
    cmove   eax, ecx                        ; the secret's octets: its suite's hash's
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_tls13_quic_discard(httpasm_tls13_connection *c, int level)
;   Forgets a level's secrets, both directions (RFC 9001 4.9: a client's Handshake keys once the
;   handshake is confirmed, 0-RTT's once 1-RTT's are in; 4.9.1-4.9.3 say when QUIC discards each
;   level's keys, and the secrets go with them): their slots zeroed, httpasm_tls13_quic_secret
;   answering 0 for them from now on. The TLS handshake goes on unhindered - the engine's own
;   copies of what it still needs (a Finished's base key, the next traffic secrets) are its own.
;   Nothing for a level out of 1..3 or a record connection. A leaf: clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_discard:function (httpasm_tls13_quic_discard.end - httpasm_tls13_quic_discard)
align 16
httpasm_tls13_quic_discard:
    mov     rax, [rdi + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .done
    lea     ecx, [rsi - 1]
    cmp     ecx, 2
    ja      .done
    imul    edi, ecx, 96
    lea     rdi, [rax + QS_SECRETS + rdi]   ; the level's two slots, the peer's first
    mov     dword [rax + QS_SUITES + rcx * 4], 0   ; (their two suites: a dword at the level's)
    shl     ecx, 1
    mov     esi, 3
    shl     esi, cl                         ; the level's two bits
    not     esi
    and     [rax + QS_HAVE], sil
    xor     eax, eax
    mov     ecx, 96
    rep     stosb
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_quic_params(const httpasm_tls13_connection *c, const uint8_t **params,
;                               size_t *length)
;   The peer's transport parameters (RFC 9001 8.2) as its ClientHello or EncryptedExtensions
;   carried them, copied when they came: *params and *length (either may be NULL), valid until
;   the connection is wiped. Returns 0, or -1 before they came (a server's until it read the
;   ClientHello, a client's until the EncryptedExtensions) or on a record connection. Their
;   meaning - and their validation, RFC 9000 7.3's and 18.2's rules - is QUIC's; a client reads
;   a server's as authenticated only once the handshake completes (RFC 9001 4.1.3). A leaf:
;   clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_params:function (httpasm_tls13_quic_params.end - httpasm_tls13_quic_params)
align 16
httpasm_tls13_quic_params:
    mov     rcx, [rdi + httpasm_tls13_connection.quic]
    mov     eax, -1
    test    rcx, rcx
    jz      .done
    test    byte [rcx + QS_FLAGS], QF_PEER
    jz      .done
    test    rsi, rsi
    jz      .pointer_given
    lea     rax, [rcx + QS_PEER]
    mov     [rsi], rax
.pointer_given:
    test    rdx, rdx
    jz      .length_given
    mov     rax, [rcx + QS_PEER_LENGTH]
    mov     [rdx], rax
.length_given:
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_quic_version(httpasm_tls13_connection *c, uint32_t version)
;   (M4 step 4a-2) The QUIC version a QUIC connection runs (RFC 9369 5): a server's tickets carry
;   it, and a QUIC ticket resumes only under the version that issued it (RFC9369-5-2: a server
;   MUST NOT accept a ticket from another version) - set before the ClientHello is taken, after a
;   compatible negotiation's switch (RFC 9368 2.3). Unset, it is 0: tickets of 0 resume under 0
;   alone. A client's is kept and used for nothing (the client checks a session's version
;   itself, RFC9369-5-1). Returns 0, or -1 for a record connection. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_version:function (httpasm_tls13_quic_version.end - httpasm_tls13_quic_version)
align 16
httpasm_tls13_quic_version:
    mov     rcx, [rdi + httpasm_tls13_connection.quic]
    mov     eax, -1
    test    rcx, rcx
    jz      .done
    mov     [rcx + QS_VERSION], esi
    xor     eax, eax
.done:
    ret
.end:
