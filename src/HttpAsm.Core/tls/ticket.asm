; =============================================================================
; tls/ticket.asm - TLS 1.3's session tickets, the server's side (RFC 9846 4.7.1, 4.3.11;
; docs/DESIGN.md M2 4e): the ticket keys the caller rotates (httpasm_tls13_ticket_keys, read under
; a sequence lock so a rotation never makes a worker wait), and a ticket sealed from a session's
; state and opened back.
;
; A ticket (HTTPASM_TLS_TICKET_LENGTH, 240 octets): the key's 16-octet name, a 16-octet salt
; drawn for it, the state (httpasm_tls13_ticket_state, 192 octets) sealed by ChaCha20-Poly1305
; under a key of its own - HMAC-SHA256(the key's secret, "httpasm ticket" || salt) - with a zero
; nonce (each ticket's key seals once, so no nonce repeats however many tickets one secret
; seals; ChaCha20 keeps no key schedule, so a key per ticket costs one HMAC), the name and the
; salt as associated data, then the tag. Opening matches the name against the current key's and
; the previous one's, derives the same key and verifies the tag. Anything else - a length not
; 240, a name of no key we hold, a tag that does not verify, a version not ours - is not one of
; our tickets: the caller passes it over (4.3.11: unknown PSKs SHOULD simply be ignored).
;
; The keys (httpasm_tls13_ticket_keys): a sequence number, odd while httpasm_tls13_ticket_keys_add
; writes; a reader copies what it needs between two reads of the same even sequence, or reads
; again. x86-64 keeps loads in order with loads and stores with stores, and every access here is
; a plain move (no string instruction, whose stores may reorder among themselves), so a copy that
; saw a write's first store sees the sequence it made odd. Writers are the caller's to serialize.
;
; Constant time: the key's derivation and the AEAD are; the tag's verdict is public by design (an
; AEAD's), and so is an opened state but its PSK (its suite, times and flags steer the handshake;
; the PSK only enters the key schedule).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_hmac_sha256
extern httpasm_chacha20_poly1305_seal
extern httpasm_chacha20_poly1305_open
extern httpasm_tls13_expand_label
extern httpasm_tls13_certificate_entry
extern ha_tls_draw
extern ha_tls_now
extern ha_tls_out_free
extern ha_tls_flight_begin
extern ha_tls_flight_put
extern ha_tls_flight_end

; ha_tls_ticket_seal's and _open's frame
TK_KEY          equ 0                               ; the key: its name (16), then its secret (32)
TK_SECRET       equ TK_KEY + 16
TK_INFO         equ TK_KEY + 48                     ; "httpasm ticket" || salt (30): the HMAC's data
TK_AEAD         equ TK_INFO + 32                    ; the ticket's own key (32)
TK_NONCE        equ TK_AEAD + 32                    ; 12 zero octets (and 4 to keep the size)
TK_FRAME        equ TK_NONCE + 16                   ; 144: three pushes + this keep rsp 16-aligned
TK_LABEL_LENGTH equ 14

; ha_tls_tickets_send's frame: the state, then the NewSessionTicket built (4.7.1): its header,
; ticket_lifetime, ticket_age_add, ticket_nonce (one octet and its length), the ticket's length,
; the ticket, the extensions (early_data's 8 at most and their length)
TT_STATE        equ 0
TT_MESSAGE      equ TT_STATE + HTTPASM_TLS_TICKET_STATE
TT_IDENTITY     equ TT_MESSAGE + 16
TT_FRAME        equ (TT_IDENTITY + HTTPASM_TLS_IDENTITY_MAX + 2 + 8 + 15) / 16 * 16 + 8
                                                    ; (four pushes + this: rsp 16-aligned)
    times -(TT_FRAME > 4032) db 0                   ; (one subtraction takes it)
    times -(TT_MESSAGE + 16 + httpasm_tls_extensions_size > TT_FRAME) db 0
                                                    ; (the leaf's walk uses the message's room)
    ; (4f: the state's two hashes and the connection's sit side by side, copied as one)
    times -(httpasm_tls13_ticket_state.alpn != httpasm_tls13_ticket_state.server_name + 32) db 0
    times -(httpasm_tls13_connection.alpn_hash != httpasm_tls13_connection.name_hash + 32) db 0
    ; TT_PENDING_POW2 (M2 step 6c): ha_tls_tickets_send seals a record every
    ; HTTPASM_TLS_TICKETS_PENDING tickets by masking the nonce, which asks a power of two (a
    ; "times" check, not an %if: the coverage instrumenter cannot preprocess an %if over equ
    ; symbols alone, and leaves such a source unmarked)
    times -((HTTPASM_TLS_TICKETS_PENDING & (HTTPASM_TLS_TICKETS_PENDING - 1)) != 0) db 0

section .rodata
tk_label:       db "httpasm ticket"
tt_resumption:  db "resumption"                     ; (4.7.1: the ticket's PSK's label)

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_ticket_keys_add(httpasm_tls13_ticket_keys *keys, const uint8_t name[16],
;                                   const uint8_t secret[32])
;   Makes name and secret the current ticket key: new tickets are sealed under it, and the key
;   that was current is kept for opening only (its tickets still resume until their lifetime
;   ends); an older one is dropped (its tickets no longer open: those clients get a full
;   handshake). keys starts zeroed (no key: no tickets). Returns 0, or -1 when name is the
;   current key's (tickets are matched by name: a second key of one name would make the first
;   one's tickets fail their tag). Writers must not overlap (the caller's lock); connections
;   reading the keys on other threads are never stopped. A leaf: clobbers rax, rcx.
;   Footgun: name and secret must be new for every key (the random source's); a secret used
;   under two names lets either name's tickets open under the other.
; -----------------------------------------------------------------------------
global httpasm_tls13_ticket_keys_add:function (httpasm_tls13_ticket_keys_add.end - httpasm_tls13_ticket_keys_add)
align 16
httpasm_tls13_ticket_keys_add:
    cmp     dword [rdi + httpasm_tls13_ticket_keys.count], 0
    je      .write
    mov     rax, [rsi]
    mov     rcx, [rsi + 8]
    cmp     rax, [rdi + httpasm_tls13_ticket_keys.names]
    jne     .write
    cmp     rcx, [rdi + httpasm_tls13_ticket_keys.names + 8]
    jne     .write
    mov     eax, -1                         ; the current key's name again
    ret
.write:
    ; the sequence odd first: a reader overlapping the write sees it and reads again
    mov     rax, [rdi + httpasm_tls13_ticket_keys.sequence]
    inc     rax
    mov     [rdi + httpasm_tls13_ticket_keys.sequence], rax
    ; the current key becomes the previous one (names[1], secrets[1] <- [0])
%assign k 0
%rep 2
    mov     rax, [rdi + httpasm_tls13_ticket_keys.names + k]
    mov     [rdi + httpasm_tls13_ticket_keys.names + 16 + k], rax
%assign k k + 8
%endrep
%assign k 0
%rep 4
    mov     rax, [rdi + httpasm_tls13_ticket_keys.secrets + k]
    mov     [rdi + httpasm_tls13_ticket_keys.secrets + 32 + k], rax
%assign k k + 8
%endrep
    ; the new key current
%assign k 0
%rep 2
    mov     rax, [rsi + k]
    mov     [rdi + httpasm_tls13_ticket_keys.names + k], rax
%assign k k + 8
%endrep
%assign k 0
%rep 4
    mov     rax, [rdx + k]
    mov     [rdi + httpasm_tls13_ticket_keys.secrets + k], rax
%assign k k + 8
%endrep
    mov     eax, [rdi + httpasm_tls13_ticket_keys.count]
    inc     eax
    mov     ecx, 2
    cmp     eax, ecx
    cmova   eax, ecx
    mov     [rdi + httpasm_tls13_ticket_keys.count], eax
    ; the sequence even again: the keys stand
    mov     rax, [rdi + httpasm_tls13_ticket_keys.sequence]
    inc     rax
    mov     [rdi + httpasm_tls13_ticket_keys.sequence], rax
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ticket_key: rdi = the keys, rsi = a name (16 octets) to find, or 0 for the current key,
;   rdx = out (48 octets: the key's name, then its secret) -> eax = 0, or -1 when no key held has
;   the name (or none is held). Read under the sequence lock (see the header); the name compare is
;   of public octets (a ticket's first 16). A leaf: clobbers rax, rcx, r8, r9, r10, r11.
; -----------------------------------------------------------------------------
global ha_tls_ticket_key:function hidden (ha_tls_ticket_key.end - ha_tls_ticket_key)
align 16
ha_tls_ticket_key:
.again:
    mov     r8, [rdi + httpasm_tls13_ticket_keys.sequence]
    test    r8b, 1
    jnz     .busy                           ; a key is being added: wait for it
    mov     ecx, [rdi + httpasm_tls13_ticket_keys.count]
    xor     r9d, r9d                        ; the slot's offset in names (0 or 16)
    test    ecx, ecx
    jz      .none
    test    rsi, rsi
    jz      .copy                           ; the current key
    mov     r10, [rsi]
    mov     r11, [rsi + 8]
    cmp     r10, [rdi + httpasm_tls13_ticket_keys.names]
    jne     .previous
    cmp     r11, [rdi + httpasm_tls13_ticket_keys.names + 8]
    je      .copy
.previous:
    cmp     ecx, 2
    jb      .none
    mov     r9d, 16
    cmp     r10, [rdi + httpasm_tls13_ticket_keys.names + 16]
    jne     .none
    cmp     r11, [rdi + httpasm_tls13_ticket_keys.names + 24]
    jne     .none
.copy:
    ; the name (16) and the secret (32) of slot r9 / 16
    mov     rax, [rdi + httpasm_tls13_ticket_keys.names + r9]
    mov     [rdx], rax
    mov     rax, [rdi + httpasm_tls13_ticket_keys.names + r9 + 8]
    mov     [rdx + 8], rax
    add     r9, r9                          ; the secret's offset: 0 or 32
%assign k 0
%rep 4
    mov     rax, [rdi + httpasm_tls13_ticket_keys.secrets + r9 + k]
    mov     [rdx + 16 + k], rax
%assign k k + 8
%endrep
    cmp     r8, [rdi + httpasm_tls13_ticket_keys.sequence]
    jne     .again                          ; a write overlapped: the copy may be torn
    xor     eax, eax
    ret
.none:
    cmp     r8, [rdi + httpasm_tls13_ticket_keys.sequence]
    jne     .again                          ; (a write overlapped the search)
    mov     eax, -1
    ret
.busy:
    pause
    jmp     .again
.end:

; -----------------------------------------------------------------------------
; ha_tls_ticket_seal: rbx = the connection (a server's), rsi = a state
;   (httpasm_tls13_ticket_state), rdi = out (HTTPASM_TLS_TICKET_LENGTH octets) -> rax = the
;   ticket's octets; 0 when the configuration's keys hold none (no ticket); or
;   -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the random source failed (the salt: the caller's
;   connection then fails as at any draw). The frame (the key's secret, the ticket's key) wiped
;   whatever the outcome. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_ticket_seal:function hidden (ha_tls_ticket_seal.end - ha_tls_ticket_seal)
align 16
ha_tls_ticket_seal:
    push    r12
    push    r13
    push    r14
    sub     rsp, TK_FRAME                   ; (three pushes + 144: rsp 16-aligned at the calls)
    mov     r12, rsi                        ; the state
    mov     r13, rdi                        ; the ticket
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_keys]
    xor     r14d, r14d                      ; the answer: no ticket, until one is made
    test    rdi, rdi
    jz      .done
    xor     esi, esi                        ; the current key
    lea     rdx, [rsp + TK_KEY]
    call    ha_tls_ticket_key
    test    eax, eax
    jnz     .done
    ; the salt, drawn where it goes (after the name)
    lea     rdi, [r13 + 16]
    mov     esi, 16
    call    ha_tls_draw
    mov     r14, rax
    test    rax, rax
    jnz     .done                           ; (-internal_error, all of rax)
    mov     rax, [rsp + TK_KEY]
    mov     [r13], rax
    mov     rax, [rsp + TK_KEY + 8]
    mov     [r13 + 8], rax
    lea     rsi, [r13 + 16]
    call    tk_derive
    ; seal(key, nonce, aad: name || salt, the state, out: after them, tag: after that)
    sub     rsp, 16
    lea     rax, [r13 + 32]
    mov     [rsp], rax                      ; out
    lea     rax, [r13 + 32 + HTTPASM_TLS_TICKET_STATE]
    mov     [rsp + 8], rax                  ; tag
    lea     rdi, [rsp + 16 + TK_AEAD]
    lea     rsi, [rsp + 16 + TK_NONCE]
    mov     rdx, r13
    mov     ecx, 32
    mov     r8, r12
    mov     r9d, HTTPASM_TLS_TICKET_STATE
    call    httpasm_chacha20_poly1305_seal  ; (refuses only lengths past its bounds: 192 is not)
    add     rsp, 16
    mov     r14d, HTTPASM_TLS_TICKET_LENGTH
.done:
    mov     rdi, rsp                        ; the frame wiped: the secret and the ticket's key
    xor     eax, eax
    mov     ecx, TK_FRAME
    rep     stosb
    mov     rax, r14
    add     rsp, TK_FRAME
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_ticket_open: rbx = the connection (a server's), rsi = an identity (a PskIdentity's
;   identity), rdx = its octets, rdi = out (a httpasm_tls13_ticket_state) -> eax = 0 when it is a
;   ticket of ours whose tag verifies and whose version is ours (out then the state: its PSK
;   secret, the rest public), or -1 when it is not (out then zeros, or untouched before the
;   tag's check). The frame wiped. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_ticket_open:function hidden (ha_tls_ticket_open.end - ha_tls_ticket_open)
align 16
ha_tls_ticket_open:
    push    r12
    push    r13
    push    r14
    sub     rsp, TK_FRAME
    mov     r12, rdi                        ; the state
    mov     r13, rsi                        ; the identity
    mov     r14d, -1                        ; not ours, until it opens
    cmp     rdx, HTTPASM_TLS_TICKET_LENGTH
    jne     .done
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_keys]
    test    rdi, rdi
    jz      .done
    mov     rsi, r13                        ; the key its name names
    lea     rdx, [rsp + TK_KEY]
    call    ha_tls_ticket_key
    test    eax, eax
    jnz     .done
    lea     rsi, [r13 + 16]
    call    tk_derive
    ; open(key, nonce, aad: name || salt, the sealed state, its length, the tag, out)
    sub     rsp, 16
    lea     rax, [r13 + 32 + HTTPASM_TLS_TICKET_STATE]
    mov     [rsp], rax                      ; tag
    mov     [rsp + 8], r12                  ; out
    lea     rdi, [rsp + 16 + TK_AEAD]
    lea     rsi, [rsp + 16 + TK_NONCE]
    mov     rdx, r13
    mov     ecx, 32
    lea     r8, [r13 + 32]
    mov     r9d, HTTPASM_TLS_TICKET_STATE
    call    httpasm_chacha20_poly1305_open  ; (its verdict declassified inside: an AEAD's)
    add     rsp, 16
    test    eax, eax
    jnz     .done
    ; opened: the state's fields before its PSK steer the handshake (public by design: the
    ; header); the PSK stays secret
    HA_DECLASSIFY_MEM r12, httpasm_tls13_ticket_state.psk
    cmp     byte [r12 + httpasm_tls13_ticket_state.version], HTTPASM_TLS_TICKET_VERSION
    je      .ours
    ; another version's state (a later release's ticket, under a key we share): not ours, and
    ; its PSK, opened, is not left in the caller's memory
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, HTTPASM_TLS_TICKET_STATE
    rep     stosb
    jmp     .done
.ours:
    xor     r14d, r14d
.done:
    mov     rdi, rsp
    xor     eax, eax
    mov     ecx, TK_FRAME
    rep     stosb
    mov     eax, r14d
    add     rsp, TK_FRAME
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; tk_derive: rsi = a ticket's salt (16 octets), the key's secret at the caller's TK_SECRET: the
; ticket's own key, HMAC-SHA256(secret, "httpasm ticket" || salt), into the caller's TK_AEAD, and
; the zero nonce into TK_NONCE. Called with the caller's frame at rsp + 8 (its return address
; below it). Clobbers the caller-saved registers.
tk_derive:
    lea     rdi, [rsp + 8 + TK_INFO]
    lea     rax, [rel tk_label]
    mov     rcx, [rax]
    mov     [rdi], rcx
    mov     ecx, [rax + 8]
    mov     [rdi + 8], ecx
    movzx   ecx, word [rax + 12]
    mov     [rdi + 12], cx                  ; "httpasm ticket": 14 octets
    mov     rcx, [rsi]
    mov     [rdi + TK_LABEL_LENGTH], rcx
    mov     rcx, [rsi + 8]
    mov     [rdi + TK_LABEL_LENGTH + 8], rcx
    xor     eax, eax
    mov     [rsp + 8 + TK_NONCE], rax
    mov     [rsp + 8 + TK_NONCE + 8], rax
    sub     rsp, 8                          ; (realigned for the call: rsp was 8 below 16)
    lea     rdi, [rsp + 16 + TK_SECRET]     ; hmac(key, key_length, data, n, out)
    mov     esi, 32
    lea     rdx, [rsp + 16 + TK_INFO]
    mov     ecx, TK_LABEL_LENGTH + 16
    lea     r8, [rsp + 16 + TK_AEAD]
    call    httpasm_hmac_sha256
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_tls_tickets_send: rbx = a server connection that has just completed its handshake (its
;   resumption secret made, our application key writing, no flight open): the tickets it owes
;   (.tickets_owed, tls/server.asm's count), NewSessionTickets (4.7.1) packed into one flight of
;   records (as few as they fill, HTTPASM_TLS_TICKETS_PENDING to a record at most - what a client
;   of ours keeps from one: M2 step 6c; a ticket per record before) - each its
;   ticket_age_add drawn fresh (4 octets), its ticket_nonce the connection's counter (one octet:
;   unique per connection, 4.7.1), its PSK HKDF-Expand-Label(resumption_secret, "resumption",
;   nonce, Hash.length), the state (the suite, the PSK, the times - the chain's authentication,
;   carried through resumptions, and the lifetime cut to what is left of its seven days
;   (4.7.1-15) - the 0-RTT allowance, the client's authentication: this handshake's leaf hashed,
;   or a resumed one's carried over; 4f's hashes of the server_name and the protocol)
;   sealed by ha_tls_ticket_seal (a salt drawn) or kept by the caller's store, and early_data
;   with the configuration's max_early_data when 0-RTT is configured. As many as fit: a full
;   output (the caller left too much untaken), a clock that reads 0, a store that declines, and
;   no key held stop the sending quietly (tickets are an offer). -> eax = 0, or
;   -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the random source failed (the connection fails, as at
;   any draw). The frame (the state's PSK) wiped. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_tickets_send:function hidden (ha_tls_tickets_send.end - ha_tls_tickets_send)
align 16
ha_tls_tickets_send:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, TT_FRAME
    xor     r15d, r15d                      ; the answer
    ; one flight for every ticket (M2 step 6c): the messages packed in as few records as they fill
    ; - one record for the usual two, where a record each cost the peer a record's overhead and
    ; an AEAD open more, and broke BoGo's packing check (a handshake record not full, then
    ; another handshake record)
    call    ha_tls_flight_begin
.next:
    cmp     byte [rbx + httpasm_tls13_connection.tickets_owed], 0
    je      .done
    call    ha_tls_now
    test    rax, rax
    jz      .stop                           ; no clock: a ticket's age could not be judged
    mov     r12, rax
    ; ---- the state
    lea     rdi, [rsp + TT_STATE]
    xor     eax, eax
    mov     ecx, HTTPASM_TLS_TICKET_STATE
    rep     stosb
    mov     byte [rsp + TT_STATE + httpasm_tls13_ticket_state.version], HTTPASM_TLS_TICKET_VERSION
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.suite], ax
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.created], r12
    ; the name and the protocol it is issued under (4f): taken back under that server_name alone
    ; (RFC 6066 3), its 0-RTT under that protocol alone (RFC 9846 4.3.10)
    lea     rdi, [rsp + TT_STATE + httpasm_tls13_ticket_state.server_name]
    lea     rsi, [rbx + httpasm_tls13_connection.name_hash]
    mov     ecx, 64                         ; (.name_hash and .alpn_hash, as the state's two)
    rep     movsb
    ; the chain's authentication (4.7.1-15): a resumed handshake's is its ticket's (.psk kept it);
    ; a full one authenticated now (its first ticket records the time for the rest)
    mov     rax, [rbx + httpasm_tls13_connection.authenticated]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jnz     .chain_known
    test    rax, rax
    jnz     .chain_known
    mov     rax, r12
    mov     [rbx + httpasm_tls13_connection.authenticated], rax
.chain_known:
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.authenticated], rax
    ; the lifetime: the configuration's, cut to the whole seconds left of the chain's seven days;
    ; none left, no more tickets (the next connection authenticates afresh)
    add     rax, HTTPASM_TLS_TICKET_LIFETIME_MAX * 1000
    sub     rax, r12
    jbe     .stop                           ; (its seven days are over, or end now)
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    test    rax, rax
    jz      .stop                           ; (less than a second left)
    mov     rcx, [rbx + httpasm_tls13_connection.config]
    mov     ecx, [rcx + httpasm_tls13_server_config.ticket_lifetime]
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.lifetime], eax
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     ecx, [rax + httpasm_tls13_server_config.max_early_data]
    test    ecx, ecx
    jz      .allowance
    ; (M4 step 3) a QUIC ticket's allowance is 0xffffffff whatever ours (RFC 9001 4.6.1-2#1:
    ; "Servers MUST NOT send the early_data extension with a max_early_data_size field set to any
    ; value other than 0xffffffff": QUIC bounds 0-RTT by its flow control, not TLS)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    je      .allowance_set
    mov     ecx, 0xFFFFFFFF
.allowance_set:
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.max_early_data], ecx
    or      byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_EARLY_DATA
.allowance:
    ; (M4 step 3) issued over QUIC: the state says so, with the early-data context's hash - its
    ; 0-RTT is taken back only on QUIC under the same context (tls/server.asm's .early) - in the
    ; first 12 octets, and (M4 step 4a-2) the QUIC version the connection runs in the last 4, big-
    ; endian: the ticket resumes only under that version (RFC9369-5-2, tls/server.asm's PSK walk)
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .transport_marked
    or      byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_QUIC
    movdqu  xmm0, [rax + QS_CONTEXT]
    movdqu  [rsp + TT_STATE + httpasm_tls13_ticket_state.quic_context], xmm0
    mov     ecx, [rax + QS_VERSION]
    bswap   ecx
    mov     [rsp + TT_STATE + httpasm_tls13_ticket_state.quic_context + 12], ecx
.transport_marked:
    ; the client's authentication behind the PSK: a resumed handshake carries its ticket's over;
    ; a full one with a client certificate records its leaf's hash (the chain stays behind:
    ; httpasm_tls13_resumed reports the hash)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .here
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .authenticated
    lea     rdi, [rsp + TT_STATE + httpasm_tls13_ticket_state.client_leaf]
    lea     rsi, [rbx + httpasm_tls13_connection.resumed_leaf]
    mov     ecx, 32
    rep     movsb
    jmp     .leaf_set
.here:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jz      .authenticated
    cmp     dword [rbx + httpasm_tls13_connection.peer_count], 0
    je      .authenticated                  ; the client declined: no certificate behind it
    mov     rdi, [rbx + httpasm_tls13_connection.peer]   ; entry(list, length, 0, &cert, &n, &ext)
    mov     rsi, [rbx + httpasm_tls13_connection.peer_length]
    xor     edx, edx
    lea     rcx, [rsp + TT_MESSAGE]
    lea     r8, [rsp + TT_MESSAGE + 8]
    lea     r9, [rsp + TT_MESSAGE + 16]     ; (the message's room, free until it is built)
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .authenticated                  ; (never: the list was read whole when it came)
    mov     rdi, [rsp + TT_MESSAGE]         ; sha256(cert, n, digest)
    mov     rsi, [rsp + TT_MESSAGE + 8]
    lea     rdx, [rsp + TT_STATE + httpasm_tls13_ticket_state.client_leaf]
    call    httpasm_sha256
.leaf_set:
    or      byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    ; (6f) and whether the engine validated that chain - in this handshake, or behind the ticket
    ; it resumed: a validating configuration resumes a ticket with a certificate only so
    cmp     byte [rbx + httpasm_tls13_connection.verified], 0
    je      .authenticated
    or      byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_VERIFIED
    ; (8b) and whether it judged that chain's SCTs compliant - in this handshake (TS_CT_COMPLIANT),
    ; or behind the ticket it resumed (its flags' CT): a configuration with ct_logs resumes only so
    test    byte [rbx + httpasm_tls13_connection.staple], TS_CT_COMPLIANT
    jnz     .ct_compliant
    cmp     byte [rbx + httpasm_tls13_connection.verified], 2
    jne     .authenticated
    test    byte [rbx + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CT
    jz      .authenticated
.ct_compliant:
    or      byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_CT
.authenticated:
    ; ---- ticket_age_add, fresh for each ticket (4.7.1), drawn first
    lea     rdi, [rsp + TT_STATE + httpasm_tls13_ticket_state.age_add]
    mov     esi, 4
    call    ha_tls_draw
    test    rax, rax
    jnz     .failed
    ; ---- the nonce (the message's own octet) and the PSK it makes
    movzx   eax, byte [rbx + httpasm_tls13_connection.ticket_nonce]
    mov     [rsp + TT_MESSAGE + 13], al
    sub     rsp, 16                         ; expand_label's two stack arguments (out, length)
    lea     rax, [rsp + 16 + TT_STATE + httpasm_tls13_ticket_state.psk]
    mov     [rsp], rax
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    mov     [rsp + 8], rax
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    lea     rsi, [rbx + httpasm_tls13_connection.resumption]
    lea     rdx, [rel tt_resumption]
    mov     ecx, 10
    lea     r8, [rsp + 16 + TT_MESSAGE + 13]
    mov     r9d, 1
    call    httpasm_tls13_expand_label      ; (0: its arguments are within every bound)
    add     rsp, 16
    ; ---- the identity: sealed here, or the caller's store's
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r8, [rax + httpasm_tls13_server_config.ticket_store]
    test    r8, r8
    jz      .seal
    mov     rdi, [rax + httpasm_tls13_server_config.ticket_context]  ; store(context, state,
    lea     rsi, [rsp + TT_STATE]           ; identity, capacity)
    lea     rdx, [rsp + TT_IDENTITY]
    mov     ecx, HTTPASM_TLS_IDENTITY_MAX
    call    r8
    test    rax, rax
    jle     .stop                           ; declined (0), or a failure of its own
    cmp     rax, HTTPASM_TLS_IDENTITY_MAX
    ja      .stop                           ; past the room it was given: nothing sent
    jmp     .identity
.seal:
    lea     rsi, [rsp + TT_STATE]
    lea     rdi, [rsp + TT_IDENTITY]
    call    ha_tls_ticket_seal
    test    rax, rax
    js      .failed                         ; (the salt's draw failed)
    jz      .stop                           ; no key held
.identity:
    mov     r13, rax                        ; the ticket's octets
    ; ---- the message: type and length, lifetime, age_add, nonce, ticket, extensions
    lea     r14, [rsp + TT_MESSAGE]
    mov     eax, [rsp + TT_STATE + httpasm_tls13_ticket_state.lifetime]
    bswap   eax
    mov     [r14 + 4], eax
    mov     eax, [rsp + TT_STATE + httpasm_tls13_ticket_state.age_add]
    bswap   eax
    mov     [r14 + 8], eax
    mov     byte [r14 + 12], 1              ; ticket_nonce<0..255>: its one octet at 13
    mov     eax, r13d
    xchg    al, ah
    mov     [r14 + 14], ax                  ; ticket<1..2^16-1>
    lea     rdi, [r14 + 16 + r13]
    xor     ecx, ecx
    test    byte [rsp + TT_STATE + httpasm_tls13_ticket_state.flags], HTTPASM_TLS_TICKET_EARLY_DATA
    jz      .extensions
    mov     dword [rdi + 2], 0x04002A00     ; early_data: 00 2a 00 04, max_early_data_size
    mov     eax, [rsp + TT_STATE + httpasm_tls13_ticket_state.max_early_data]
    bswap   eax
    mov     [rdi + 6], eax
    mov     ecx, 8
.extensions:
    mov     eax, ecx
    xchg    al, ah
    mov     [rdi], ax
    lea     r13, [r13 + rcx + 18]           ; the message's octets
    lea     eax, [r13 - 4]
    bswap   eax
    mov     al, HTTPASM_TLS_NEW_SESSION_TICKET
    mov     [r14], eax
    HA_DECLASSIFY_MEM r14, r13              ; (public by design: a message we send - its sealed
                                            ; ticket and its age_add go to the client)
    ; ---- the room: the message in records of the write key's content size, each record's
    ; header, type and tag, after what the open record holds already (its content and its own
    ; header, type and tag: past .output_end, which ha_tls_out_free does not count), beside the
    ; reserve: not there, the sending stops (nothing half-sent)
    mov     ecx, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    dec     ecx                             ; a record's content (the type octet off)
    lea     rax, [r13 + rcx - 1]
    xor     edx, edx
    div     rcx                             ; the records, rounded up
    imul    rax, rax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    add     rax, r13
    add     rax, [rbx + httpasm_tls13_connection.flight]
    add     rax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    mov     r12, rax
    xor     edx, edx
    call    ha_tls_out_free
    cmp     rax, r12
    jb      .stop
    mov     rsi, r14
    mov     rdx, r13
    call    ha_tls_flight_put
    test    eax, eax
    jnz     .failed                         ; (never: measured above)
    inc     byte [rbx + httpasm_tls13_connection.ticket_nonce]
    ; every HTTPASM_TLS_TICKETS_PENDING tickets end their record: a client of ours keeps that
    ; many from one record (more are dropped, as 4.7.1 lets), so none of ours is lost to it (the
    ; mask asks a power of two: TT_PENDING_POW2 above holds the assembly to it)
    test    byte [rbx + httpasm_tls13_connection.ticket_nonce], HTTPASM_TLS_TICKETS_PENDING - 1
    jnz     .owed
    call    ha_tls_flight_end
    test    eax, eax
    jnz     .failed
    call    ha_tls_flight_begin
.owed:
    dec     byte [rbx + httpasm_tls13_connection.tickets_owed]
    jmp     .next
.failed:
    mov     r15d, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.stop:
    mov     byte [rbx + httpasm_tls13_connection.tickets_owed], 0
.done:
    ; the open record sealed - unless the random source failed: the caller fails the connection,
    ; which drops an open record unsent (ha_tls_fail)
    test    r15d, r15d
    jnz     .wipe
    call    ha_tls_flight_end
    mov     r15d, eax                       ; (0, or -INTERNAL_ERROR: the key refused its record)
.wipe:
    mov     rdi, rsp                        ; the frame wiped: the state's PSK
    xor     eax, eax
    mov     ecx, TT_FRAME
    rep     stosb
    mov     eax, r15d
    add     rsp, TT_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:
