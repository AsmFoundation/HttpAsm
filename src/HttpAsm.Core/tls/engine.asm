; =============================================================================
; tls/engine.asm - the TLS 1.3 engine's connection (RFC 9846 5, 6, 4.7.3, Appendix E.4): records
; in (one a call, opened in place in the caller's buffer) and out (sealed into the caller's
; output span), the handshake messages' reassembly across records and their transcript, the
; alerts, application data, close_notify and KeyUpdate. What a handshake says is the role's
; (tls/server.asm, tls/client.asm): the engine hands it whole messages and sends what it answers.
;
; The caller's memory (httpasm_tls13_server_init, httpasm_tls13_client_init) holds two spans
; beside the connection, and with client authentication (a server's) or always (a client's) a
; third, the peer's chain between them:
;   - the reassembly span (.message): a handshake message that goes on past its record is
;     gathered there, the configuration's max_message octets at most (illegal_parameter past
;     that, also for a message whole in one record, so that what is accepted does not depend
;     on how the peer cut its records); a message whole in its record is read in place;
;   - the output span (.output): every record we send, queued from .output_start to .output_end
;     and taken by the caller (httpasm_tls13_output, _output_done), moved back to the span's
;     front when the caller has taken some and room is wanted. A handshake flight is built in
;     place there: its messages are written where their record's content goes and each record
;     is sealed in place as it fills (httpasm_tls13_seal takes its content at out + 5), so a
;     flight is never copied. TE_ALERT_RESERVE octets stay free at all times for a failure's
;     alert.
;
; Records in (httpasm_tls13_receive), by RFC 9846 5:
;   - plaintext before the peer's handshake key (TF_READ_KEY): handshake and alert records;
;   - protected after it: application_data records whose inner type is handshake, alert or
;     application_data (a protected change_cipher_spec, or any other type: unexpected_message);
;     a plaintext alert is still taken until the handshake completes (a peer that failed before
;     it had keys sends one in the clear, Appendix A.1's note), and refused after;
;   - change_cipher_spec, plaintext, the one octet 0x01, after the first ClientHello and before
;     the peer's Finished: dropped (Appendix E.4); any other: unexpected_message;
;   - no handshake record is empty, and no record of another type may come while a handshake
;     message is being gathered (5.1: unexpected_message); a message that changes a key must end
;     its record (5.1: unexpected_message otherwise);
;   - records that bring nothing (change_cipher_spec, empty application data, KeyUpdate,
;     user_canceled) are taken TE_IGNORED_MAX in a row at most;
;   - rejected early data (TF_SKIP_EARLY): records that fail to open under the handshake key are
;     dropped until one opens (4.3.10), their content counted against the larger of TE_EARLY_MAX
;     and the configuration's max_early_data (4e);
;   - an alert: close_notify after the handshake ends the peer's side (EVENT_CLOSED; what follows
;     is ignored, 6.1); before it, it is a failure; user_canceled is a warning; every other
;     alert, unknown ones too, ends the connection (6: error alerts, whatever their level) -
;     except (M3 step 9) a warning-level one where TLS 1.2's levels hold: TLS 1.2 negotiated, or
;     a client before its ServerHello whose hello offered 1.2 with no retry behind it (RFC 6066
;     3's unrecognized_name warning comes there): taken among the records that bring nothing.
;
; Constant time: the secrets (traffic secrets, keys) only pass through the key schedule and the
; record layer, constant time in them; this file branches on lengths, types and states, all
; public. The one secret comparison of a handshake, Finished's, is the role's.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_tls_record_length
extern httpasm_tls13_open
extern httpasm_tls13_seal
extern httpasm_tls13_record_key_init
extern httpasm_tls13_update_secret
extern httpasm_tls13_export                  ; (M2 step 6: httpasm_tls13_exporter's)
extern httpasm_tls13_key_update_read
extern ha_tls_server_message
extern ha_tls_client_message
extern ha_tls_tickets_send                  ; (tls/ticket.asm: those that httpasm_tls13_give_tickets lets go)
extern httpasm_tls12_record_length          ; (M3 step 9: TLS 1.2's records, tls/record12.asm)
extern httpasm_tls12_open
extern httpasm_tls12_seal
extern ha_tls12_suite                      ; (tls/record12.asm: ha_tls_place's)
extern ha_tls12_server_message              ; (tls/server12.asm)
extern ha_tls12_client_message              ; (tls/client12.asm)

section .rodata
te_ccs:         db 1                ; change_cipher_spec's one octet (ha_tls_fail's, a client's)

section .text

; -----------------------------------------------------------------------------
; ha_tls_draw: rbx = the connection, rdi = out, rsi = octets: out filled from the
;   configuration's random source -> rax = 0, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the
;   source failed (the handshake cannot go on: 6.2's internal_error). The whole of rax: a caller
;   may hand it on as a 64-bit answer (ha_tls_kex_server does, whose caller tests rax's sign;
;   an eax-only -80, zero-extended, once read there as a share 2^32 - 80 octets long, written
;   past the output span: tests/HttpAsm.Tests/TlsServerEdgeTests.FailsAtEachDraw). Clobbers the
;   caller-saved registers (the source is the caller's C function).
; -----------------------------------------------------------------------------
global ha_tls_draw:function hidden (ha_tls_draw.end - ha_tls_draw)
align 16
ha_tls_draw:
    sub     rsp, 8                          ; (rsp 16-aligned at the call)
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rdx, rsi                        ; random(context, out, length)
    mov     rsi, rdi
    mov     rdi, [rax + httpasm_tls13_server_config.random_context]
    call    [rax + httpasm_tls13_server_config.random]
    add     rsp, 8
    test    eax, eax                        ; (the callback's int: its upper half is not its)
    jnz     .failed
    xor     eax, eax
    ret
.failed:
    mov     rax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR   ; (sign-extended: all of rax)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_now: rbx = the connection -> rax = its configuration's clock (wall-clock milliseconds,
;   4e), or 0 when the configuration has none or it cannot be read (the caller then makes,
;   takes and offers no ticket: an age cannot be judged without it). Either role's
;   configuration (.time sits at one offset in both: tls/config.asm asserts it). Clobbers the
;   caller-saved registers (the clock is the caller's C function).
; -----------------------------------------------------------------------------
global ha_tls_now:function hidden (ha_tls_now.end - ha_tls_now)
align 16
ha_tls_now:
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     rcx, [rax + httpasm_tls13_server_config.time]
    test    rcx, rcx
    jz      .none
    mov     rdi, [rax + httpasm_tls13_server_config.time_context]
    sub     rsp, 8                          ; (rsp 16-aligned at the call)
    call    rcx
    add     rsp, 8
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; The transcript (4.1): the running hash of the handshake's messages, under the suite's hash
; (.hash). Its snapshots are what the key schedule and the Finished MACs take.
;   ha_tls_transcript_init   starts it empty
;   ha_tls_transcript_add    rsi = octets, rdx = their count: appended
;   ha_tls_transcript_hash   rdi = out: the hash so far, .hash_length octets (a copy of the
;                            running context finalized: the transcript goes on)
;   ha_tls_transcript_digest rdi = out, esi = HTTPASM_HASH_SHA256 or _SHA384: the hash so far
;                            under that hash (M3 step 9: a TLS 1.2 CertificateVerify's), eax =
;                            its octets, or 0 when the transcript does not run under it
; Each takes rbx = the connection and clobbers the caller-saved registers.
; (M3 step 9) With the .tls12 byte's T2_TWO_HASHES, init and add run a second transcript in
; .auth_base under the other of the two hashes (SHA-384 beside a SHA-256 suite's, SHA-256 beside a
; SHA-384 one's): a TLS 1.2 server that asks for the client's certificate runs both from the
; ClientHello on, since the client's CertificateVerify may sign under either (RFC 5246 7.4.8) and
; the handshake's messages are not kept to hash again. Every caller of add gets both for free; the
; bit is never set on a TLS 1.3 connection (whose .auth_base has its own uses), so TLS 1.3 pays one
; byte test per message.
; -----------------------------------------------------------------------------
global ha_tls_transcript_init:function hidden (ha_tls_transcript_init.end - ha_tls_transcript_init)
align 16
ha_tls_transcript_init:
    sub     rsp, 8
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TWO_HASHES
    jz      .one
    ; (M3 step 9) the other hash's transcript, empty, in .auth_base
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .other256
    call    httpasm_sha384_init
    jmp     .one
.other256:
    call    httpasm_sha256_init
.one:
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_sha256_init
    add     rsp, 8
    ret
.sha384:
    call    httpasm_sha384_init
    add     rsp, 8
    ret
.end:

global ha_tls_transcript_add:function hidden (ha_tls_transcript_add.end - ha_tls_transcript_add)
align 16
ha_tls_transcript_add:
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TWO_HASHES
    jnz     .both
    sub     rsp, 8
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_sha256_update
    add     rsp, 8
    ret
.sha384:
    call    httpasm_sha512_update           ; (SHA-384's update is SHA-512's)
    add     rsp, 8
    ret
.both:
    ; (M3 step 9) T2_TWO_HASHES: the octets into the suite's transcript, then into the other
    ; hash's in .auth_base (the octets kept over the first update: the callee may clobber rsi, rdx)
    push    r12
    push    r13
    sub     rsp, 8                          ; (two pushes + 8: rsp 16-aligned at the calls)
    mov     r12, rsi
    mov     r13, rdx
    lea     rdi, [rbx + httpasm_tls13_connection.transcript]
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .both384
    call    httpasm_sha256_update           ; the suite's: SHA-256
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_sha512_update           ; the other: SHA-384
    jmp     .both_done
.both384:
    call    httpasm_sha512_update           ; the suite's: SHA-384
    lea     rdi, [rbx + httpasm_tls13_connection.auth_base]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_sha256_update           ; the other: SHA-256
.both_done:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

global ha_tls_transcript_digest:function hidden (ha_tls_transcript_digest.end - ha_tls_transcript_digest)
align 16
ha_tls_transcript_digest:
    ; the suite's own hash: the transcript's snapshot as ha_tls_transcript_hash makes it
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash]
    cmp     esi, eax
    jne     .other
    sub     rsp, 8                          ; (rsp 16-aligned at the call)
    call    ha_tls_transcript_hash
    add     rsp, 8
    movzx   eax, byte [rbx + httpasm_tls13_connection.hash_length]
    ret
.other:
    ; the other one, when T2_TWO_HASHES runs it in .auth_base: a copy finalized (the transcript
    ; goes on); 0 otherwise - a hash nobody ran over these messages, the caller's refusal
    xor     eax, eax
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TWO_HASHES
    jz      .none
    cmp     esi, HTTPASM_HASH_SHA256
    je      .copy
    cmp     esi, HTTPASM_HASH_SHA384
    jne     .none                           ; (SHA-512 and the rest: no transcript of theirs)
.copy:
    push    r12
    push    r13
    sub     rsp, httpasm_sha512_ctx_size + 8    ; a copy of the context (two pushes + this: aligned)
    mov     r12, rdi
    mov     r13d, esi
    lea     rsi, [rbx + httpasm_tls13_connection.auth_base]
    mov     rdi, rsp
    mov     ecx, httpasm_sha512_ctx_size / 8
    rep     movsq
    mov     rdi, rsp
    mov     rsi, r12
    cmp     r13d, HTTPASM_HASH_SHA384
    je      .final384
    call    httpasm_sha256_final
    mov     eax, 32
    jmp     .copied
.final384:
    call    httpasm_sha384_final
    mov     eax, 48
.copied:
    add     rsp, httpasm_sha512_ctx_size + 8    ; (a transcript's hash is public: no wipe)
    pop     r13
    pop     r12
.none:
    ret
.end:

global ha_tls_transcript_hash:function hidden (ha_tls_transcript_hash.end - ha_tls_transcript_hash)
align 16
ha_tls_transcript_hash:
    push    r12
    sub     rsp, httpasm_sha512_ctx_size    ; a copy of the context (one push + 208: aligned)
    mov     r12, rdi
    lea     rsi, [rbx + httpasm_tls13_connection.transcript]
    mov     rdi, rsp
    mov     ecx, httpasm_sha512_ctx_size / 8
    rep     movsq
    mov     rdi, rsp
    mov     rsi, r12
    cmp     byte [rbx + httpasm_tls13_connection.hash], HTTPASM_HASH_SHA384
    je      .sha384
    call    httpasm_sha256_final
    jmp     .done
.sha384:
    call    httpasm_sha384_final
.done:
    add     rsp, httpasm_sha512_ctx_size    ; (a transcript's hash is public: no wipe)
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_out_free: rbx = the connection, edx = 1 when the alert reserve may be used -> rax = the
;   octets free at the output's end. The octets the caller has taken make room: the queued ones
;   move to the span's front first (not while a flight's record is open: its content sits past
;   .output_end, where the move would leave it behind). A leaf: clobbers rcx, rsi, rdi, r8. A
;   caller building a record in place calls it first: the octets stay put until it commits them.
; -----------------------------------------------------------------------------
global ha_tls_out_free:function hidden (ha_tls_out_free.end - ha_tls_out_free)
align 16
ha_tls_out_free:
    mov     r8, [rbx + httpasm_tls13_connection.output_start]
    test    r8, r8
    jz      .measure
    cmp     qword [rbx + httpasm_tls13_connection.flight], 0
    jne     .measure
    mov     rsi, [rbx + httpasm_tls13_connection.output]
    mov     rdi, rsi
    add     rsi, r8
    mov     rcx, [rbx + httpasm_tls13_connection.output_end]
    sub     rcx, r8
    rep     movsb                           ; (the destination below the source: a forward copy
                                            ; of overlapping octets is exact)
    sub     [rbx + httpasm_tls13_connection.output_end], r8
    mov     qword [rbx + httpasm_tls13_connection.output_start], 0
.measure:
    mov     rax, [rbx + httpasm_tls13_connection.output_capacity]
    sub     rax, [rbx + httpasm_tls13_connection.output_end]
    test    edx, edx
    jnz     .done
    sub     rax, TE_ALERT_RESERVE
    jae     .done
    xor     eax, eax                        ; less than the reserve left: nothing for others
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_out_plain: rbx = the connection, esi = the content type, rdx = the content, rcx = its
;   octets (2^14 at most), r8d = 1 when the alert reserve may be used: one plaintext record
;   (TLSPlaintext, 5.1: legacy_record_version 0x0303) at the output's end. The content may
;   already lie where the record's content goes (a message built in place: left there) or
;   anywhere else (copied). -> eax = 0, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR when it does not
;   fit. A caller building in place takes the room first (ha_tls_out_free), which also moves the
;   queued octets, so this call's own measure moves nothing.
;   (M4 step 3) A QUIC connection's plaintext handshake messages - its hellos, a server's
;   HelloRetryRequest and ServerHello - are the Initial level's CRYPTO data: one chunk each
;   (ha_tls_quic_chunk, up to TE_QUIC_HELLO_MAX octets); an alert or a change_cipher_spec is
;   never sent on QUIC (RFC 9001 4.8: alerts become CONNECTION_CLOSE; 8.4: no middlebox
;   compatibility) and is dropped here, answered as queued (eax 0), so a role's path that would
;   send one goes on as if it went.
; -----------------------------------------------------------------------------
global ha_tls_out_plain:function hidden (ha_tls_out_plain.end - ha_tls_out_plain)
align 16
ha_tls_out_plain:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic
    push    r12
    push    r13
    push    r14
    mov     r12d, esi
    mov     r13, rdx
    mov     r14, rcx
    mov     edx, r8d
    call    ha_tls_out_free
    lea     rcx, [r14 + HTTPASM_TLS_RECORD_HEADER]
    cmp     rax, rcx
    jb      .no_room
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    mov     [rdi], r12b
    mov     word [rdi + 1], 0x0303
    mov     eax, r14d
    xchg    al, ah                          ; the length, big-endian
    mov     [rdi + 3], ax
    add     rdi, HTTPASM_TLS_RECORD_HEADER
    cmp     rdi, r13
    je      .placed                         ; built where it goes
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
.placed:
    lea     rax, [r14 + HTTPASM_TLS_RECORD_HEADER]
    add     [rbx + httpasm_tls13_connection.output_end], rax
    xor     eax, eax
    jmp     .done
.no_room:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.done:
    pop     r14
    pop     r13
    pop     r12
    ret
.quic:
    xor     eax, eax
    cmp     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    jne     .dropped                        ; an alert, a change_cipher_spec: never sent on QUIC
    xor     esi, esi                        ; HTTPASM_QUIC_INITIAL: the hellos' level
    jmp     ha_tls_quic_chunk               ; (a tail call: rdx, rcx, r8d as given)
.dropped:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_quic_chunk: rbx = a QUIC connection, esi = the level (HTTPASM_QUIC_*), rdx = handshake
;   octets, rcx = their count (TE_QUIC_HELLO_MAX at most), r8d = 1 when the alert reserve may be
;   used -> eax = 0 with one chunk queued at the output's end (TE_QUIC_CHUNK's layout: the level
;   where a record's type goes, 0x0303, the octets big-endian, then the octets - left in place
;   when the caller built them where the chunk's content goes, copied otherwise), or
;   -HTTPASM_TLS_ALERT_INTERNAL_ERROR when it does not fit or is longer than a chunk's length
;   field holds (nothing queued). The counterpart of ha_tls_out_plain for QUIC (M4 step 3): the
;   role's messages go out unprotected - QUIC protects the packets that carry them (RFC 9001
;   4.1.3) - and httpasm_tls13_quic_output hands each chunk to the caller with its level.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_tls_quic_chunk:function hidden (ha_tls_quic_chunk.end - ha_tls_quic_chunk)
align 16
ha_tls_quic_chunk:
    push    r12
    push    r13
    push    r14                             ; (three pushes: rsp 16-aligned at the call)
    mov     r12d, esi                       ; the level
    mov     r13, rdx                        ; the octets
    mov     r14, rcx                        ; their count
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    cmp     r14, TE_QUIC_HELLO_MAX
    ja      .done                           ; (no message the configurations allow comes near it)
    mov     edx, r8d
    call    ha_tls_out_free                 ; (moves what the caller took; rax = the room)
    lea     rcx, [r14 + HTTPASM_TLS_RECORD_HEADER]
    cmp     rax, rcx
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jb      .done
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    mov     [rdi], r12b                     ; the level, in a record type's place
    mov     word [rdi + 1], 0x0303
    mov     eax, r14d
    xchg    al, ah                          ; the octets, big-endian
    mov     [rdi + 3], ax
    add     rdi, HTTPASM_TLS_RECORD_HEADER
    cmp     rdi, r13
    je      .placed                         ; built where it goes
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb
.placed:
    lea     rax, [r14 + HTTPASM_TLS_RECORD_HEADER]
    add     [rbx + httpasm_tls13_connection.output_end], rax
    xor     eax, eax
.done:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_out_split: rbx = the connection, rdx = a handshake message (a ClientHello: 4f5's outer
;   hello, or a GREASE one, may pass 2^14 octets; M3 step 9: a TLS 1.2 server's whole plaintext
;   flight, or a TLS 1.2 client's, its messages one after the other), rcx = its octets -> eax = 0
;   with it queued as plaintext handshake records of 2^14 octets each and one of the rest (RFC
;   9846 5.1: a handshake message may span records; the initial hello's records 0x0301, a second
;   hello's and TLS 1.2's flights 0x0303), or -HTTPASM_TLS_ALERT_INTERNAL_ERROR when the output
;   cannot hold them (the caller measured the room for the message and a header per 2^14 octets:
;   never then). A message built in place, where the output's next record's content goes, stays
;   there: before each record past the first, the rest moves 5 octets up (backward: the move
;   overlaps) for that record's header; one elsewhere is copied. Clobbers the caller-saved
;   registers.
;   (M4 step 3) A QUIC connection's hello is one chunk at the Initial level, whatever its length
;   up to TE_QUIC_HELLO_MAX (CRYPTO data has no record bound to cut at: RFC 9001 4.3 lets a
;   ClientHello span packets, which is QUIC's cutting, not ours); a longer one, internal_error.
; -----------------------------------------------------------------------------
global ha_tls_out_split:function hidden (ha_tls_out_split.end - ha_tls_out_split)
align 16
ha_tls_out_split:
    push    r12
    push    r13
    push    r14                             ; (three pushes: rsp 16-aligned at the calls)
    mov     r12, rdx                        ; the next record's content
    mov     r13, rcx                        ; the octets left
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic
.next:
    mov     r14, r13
    cmp     r14, HTTPASM_TLS_PLAINTEXT_MAX
    jbe     .record
    mov     r14d, HTTPASM_TLS_PLAINTEXT_MAX
    lea     rsi, [r12 + r13 - 1]            ; the rest, 5 up, its last octet first
    lea     rdi, [rsi + HTTPASM_TLS_RECORD_HEADER]
    mov     rcx, r13
    sub     rcx, r14
    std
    rep     movsb
    cld
.record:
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, r12
    mov     rcx, r14
    xor     r8d, r8d
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .done
    ; (M2 step 6) an initial ClientHello's records carry legacy_record_version 0x0301, as RFC
    ; 9846 5.1 recommends for old servers that read it as the client's highest version; a second
    ; hello's, after a HelloRetryRequest (TF_RETRIED: set before it is built), keep 0x0303 (a
    ; MUST there). (M3 step 9) A server's flight split here (TLS 1.2's, its messages in plaintext
    ; records) keeps 0x0303: the version it negotiated (RFC 5246 6.2.1); so does a TLS 1.2
    ; client's flight after the ServerHello (T2_ON: Certificate, ClientKeyExchange,
    ; CertificateVerify). The record just queued ends at the output's end.
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .versioned
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .versioned
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .versioned
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    sub     rdi, r14
    mov     word [rdi - HTTPASM_TLS_RECORD_HEADER + 1], 0x0103   ; the octets 03 01
.versioned:
    sub     r13, r14
    jz      .done
    lea     r12, [r12 + r14 + HTTPASM_TLS_RECORD_HEADER]   ; the rest, where it moved
    jmp     .next
.quic:
    xor     esi, esi                        ; HTTPASM_QUIC_INITIAL
    mov     rdx, r12
    mov     rcx, r13
    xor     r8d, r8d
    call    ha_tls_quic_chunk               ; (its length checked there: -INTERNAL_ERROR past one)
.done:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_out_record: rbx = the connection, esi = the content type, rdx = the content, rcx = its
;   octets (a few: an alert, a KeyUpdate, a post-handshake CertificateRequest), r8d = 1 when the
;   alert reserve may be used: one record, sealed under .write once TF_WRITE_KEY is set (6.2:
;   alerts are protected once keys are in use), plaintext before - TLS 1.2's record under a TLS
;   1.2 connection (M3 step 9: httpasm_tls12_seal, the content type outside; our Finished and
;   alerts after our ChangeCipherSpec). -> eax = 0, or nonzero when it does not fit or the key
;   refuses (its record limit, or a content over the peer's record_size_limit). Nothing is
;   queued then.
;   (M4 step 3) Never a QUIC connection's: every caller is refused on QUIC before it (an alert:
;   ha_tls_fail's QUIC rule; a KeyUpdate, close_notify, a post-handshake request or 0-RTT's
;   EndOfEarlyData: QUIC has none; TLS 1.2: QUIC has none) - QUIC's handshake bytes go as chunks
;   through ha_tls_out_plain and the flight. A guard refuses a QUIC connection all the same (-1,
;   nothing queued): its TF_WRITE_KEY says a QUIC secret is installed, not a record key, and a
;   record sealed under .write would put garbage among the chunks (tests/coverage/unreachable.tsv).
; -----------------------------------------------------------------------------
global ha_tls_out_record:function hidden (ha_tls_out_record.end - ha_tls_out_record)
align 16
ha_tls_out_record:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic                           ; (unreachable: the header's guard)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_WRITE_KEY
    jz      ha_tls_out_plain
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 24                         ; [rsp]: seal's 7th argument (four pushes + 24: aligned)
    mov     r12d, esi
    mov     r13, rdx
    mov     r14, rcx
    mov     edx, r8d
    call    ha_tls_out_free
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .tls12
    lea     r15, [r14 + HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG]
    cmp     rax, r15
    jb      .refused
    mov     [rsp], r15                      ; seal(key, type, content, length, 0, out, capacity)
    lea     rdi, [rbx + httpasm_tls13_connection.write]
    mov     esi, r12d
    mov     rdx, r13
    mov     rcx, r14
    xor     r8d, r8d
    mov     r9, [rbx + httpasm_tls13_connection.output]
    add     r9, [rbx + httpasm_tls13_connection.output_end]
    call    httpasm_tls13_seal
.sealed:
    test    rax, rax
    js      .refused
    add     [rbx + httpasm_tls13_connection.output_end], rax
    xor     eax, eax
    jmp     .done
.tls12:
    ; (M3 step 9) TLS 1.2's record (tls/record12.asm): the type outside, AES-GCM's explicit nonce
    ; (counted for either AEAD: 8 octets more than ChaCha20-Poly1305 needs, never less)
    lea     r15, [r14 + HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_EXPLICIT_NONCE + HTTPASM_TLS_TAG]
    cmp     rax, r15
    jb      .refused
    lea     rdi, [rbx + httpasm_tls13_connection.write]   ; seal(key, type, content, length, out, capacity)
    mov     esi, r12d
    mov     rdx, r13
    mov     rcx, r14
    mov     r8, [rbx + httpasm_tls13_connection.output]
    add     r8, [rbx + httpasm_tls13_connection.output_end]
    mov     r9, r15
    call    httpasm_tls12_seal
    jmp     .sealed
.refused:
    mov     eax, -1
.done:
    add     rsp, 24
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.quic:
    mov     eax, -1                         ; (the guard: refused, nothing queued)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_out_handshake: rbx = the connection (its keys in use: after the handshake), rdx = a whole
;   handshake message, rcx = its octets -> eax = 0 with the message queued in records of the
;   write key's content size (its limit less the type octet): one record when it fits one, more
;   under a small record_size_limit (4f3: a post-handshake CertificateRequest carrying
;   delegated_credential is 73 octets, 79 with RFC 9963's code points, and a limit of 64 leaves
;   63 to a record); or -1 with nothing queued, when the output cannot hold them all with the
;   alert reserve kept. Under AES-GCM, when the records would leave the write key fewer than the
;   two of HTTPASM_TLS_GCM_RECORDS that httpasm_tls13_send keeps (a KeyUpdate needs one), our
;   KeyUpdate (update_not_requested) goes first, its record in the room counted. Clobbers the
;   caller-saved registers.
;   (M4 step 3) Never a QUIC connection's: its one caller, httpasm_tls13_request_certificate,
;   refuses QUIC (RFC 9001 4.4-5#1). A guard refuses one all the same (-1, nothing queued), as
;   ha_tls_out_record's does (tests/coverage/unreachable.tsv).
; -----------------------------------------------------------------------------
OH_NEEDED       equ 0                       ; the output the records need
OH_UPDATE       equ 8                       ; 1: our KeyUpdate first
OH_CHUNK        equ 16                      ; the record being queued: its content's octets

global ha_tls_out_handshake:function hidden (ha_tls_out_handshake.end - ha_tls_out_handshake)
align 16
ha_tls_out_handshake:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic                           ; (unreachable: the header's guard)
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 24                         ; (four pushes + 24: rsp 16-aligned at the calls)
    mov     r12, rdx                        ; the message
    mov     r13, rcx                        ; its octets
    mov     r14d, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    dec     r14                             ; a record's content (the limit is 64 at least)
    lea     rax, [r13 + r14 - 1]
    xor     edx, edx
    div     r14
    mov     r15, rax                        ; the records, rounded up
    imul    rcx, r15, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    add     rcx, r13
    mov     [rsp + OH_NEEDED], rcx
    mov     qword [rsp + OH_UPDATE], 0
    cmp     word [rbx + httpasm_tls13_connection.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .measure                        ; (2^64 - 1 records: no connection reaches them)
    mov     rax, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.sequence]
    lea     rax, [rax + r15 + 2]
    cmp     rax, HTTPASM_TLS_GCM_RECORDS
    jbe     .measure
    add     qword [rsp + OH_NEEDED], HTTPASM_TLS_RECORD_HEADER + 5 + 1 + HTTPASM_TLS_TAG   ; a KeyUpdate's
    mov     qword [rsp + OH_UPDATE], 1
.measure:
    xor     edx, edx                        ; (the alert reserve kept)
    call    ha_tls_out_free
    cmp     rax, [rsp + OH_NEEDED]
    jb      .refused
    cmp     qword [rsp + OH_UPDATE], 0
    je      .records
    xor     esi, esi                        ; update_not_requested
    call    ha_tls_key_update_send
    test    eax, eax
    jnz     .refused                        ; (its room was counted: only a spent epoch, 2^48 - 1
                                            ; updates, refuses it - and then the key's limit stands)
.records:
    test    r13, r13
    jz      .sent
    mov     rcx, r14
    cmp     rcx, r13
    cmova   rcx, r13
    mov     [rsp + OH_CHUNK], rcx
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, r12
    xor     r8d, r8d                        ; (the alert reserve stays)
    call    ha_tls_out_record
    test    eax, eax
    jnz     .refused                        ; (never past the first: the room was counted)
    mov     rcx, [rsp + OH_CHUNK]
    add     r12, rcx
    sub     r13, rcx
    jmp     .records
.sent:
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, 24
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.quic:
    mov     eax, -1                         ; (the guard: refused, nothing queued)
    ret
.end:

; -----------------------------------------------------------------------------
; A flight: handshake messages in protected records under .write, built in place in the output.
;   ha_tls_flight_begin   opens the first record at the output's end (queued octets moved to
;                         the front first: a flight wants all the room there is)
;   ha_tls_flight_put     rsi = octets, rdx = their count: appended; each record sealed when it
;                         holds what one may (.write's limit less the type octet) -> eax = 0,
;                         or -INTERNAL_ERROR when the output cannot hold it (the configuration's
;                         output_min is what a flight needs: only a caller that left output
;                         untaken meets this)
;   ha_tls_flight_end     seals the last record -> eax = 0 or -INTERNAL_ERROR
; The open record's content is .flight octets at .output + .output_end + 5. A failure drops an
; open record (ha_tls_fail): what is past .output_end is never sent. Each takes rbx and
; clobbers the caller-saved registers.
; (M4 step 3) On a QUIC connection the records are chunks at the write level (TE_QUIC_CHUNK
; octets of content each, where a record holds the write key's limit less its type octet), and
; "sealing" one writes its header alone: the content stays as built, unprotected (RFC 9001
; 4.1.3: QUIC protects the packets).
; -----------------------------------------------------------------------------
global ha_tls_flight_begin:function hidden (ha_tls_flight_begin.end - ha_tls_flight_begin)
align 16
ha_tls_flight_begin:
    mov     qword [rbx + httpasm_tls13_connection.flight], 0
    xor     edx, edx
    jmp     ha_tls_out_free                 ; (for its move only)
.end:

global ha_tls_flight_put:function hidden (ha_tls_flight_put.end - ha_tls_flight_put)
align 16
ha_tls_flight_put:
    push    r12
    push    r13
    push    r14                             ; (three pushes: rsp 16-aligned at the call)
    mov     r12, rsi
    mov     r13, rdx
.next:
    test    r13, r13
    jz      .done
    call    .limit                          ; -> eax = a record's limit (QUIC: a chunk's + 1)
    mov     r14d, eax
    dec     r14                             ; one record's content at most
    sub     r14, [rbx + httpasm_tls13_connection.flight]
    cmp     r14, r13
    cmova   r14, r13                        ; what goes into the open record now
    ; the output must hold the open record whole once sealed (header, content, type, tag) and
    ; keep the reserve
    mov     rax, [rbx + httpasm_tls13_connection.output_end]
    add     rax, [rbx + httpasm_tls13_connection.flight]
    lea     rax, [rax + r14 + HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG + TE_ALERT_RESERVE]
    cmp     rax, [rbx + httpasm_tls13_connection.output_capacity]
    ja      .no_room
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    add     rdi, [rbx + httpasm_tls13_connection.flight]
    add     rdi, HTTPASM_TLS_RECORD_HEADER
    mov     rsi, r12
    mov     rcx, r14
    rep     movsb
    add     r12, r14
    sub     r13, r14
    add     [rbx + httpasm_tls13_connection.flight], r14
    call    .limit
    dec     eax
    cmp     [rbx + httpasm_tls13_connection.flight], rax
    jb      .next                           ; room left in it: the next octets go there too
    call    ha_tls_flight_seal              ; full: sealed, and the next record opens
    test    eax, eax
    jz      .next
    jmp     .out
.done:
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.no_room:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .out
; .limit: eax = what a record of ours may hold, its type octet included - the write key's limit
; (2^14 + 1, or the peer's record_size_limit), or on a QUIC connection a chunk's content + 1 (no
; key, no type octet: TE_QUIC_CHUNK). A leaf: eax alone.
.limit:
    mov     eax, TE_QUIC_CHUNK + 1
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .limit_known
    mov     eax, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
.limit_known:
    ret
.end:

global ha_tls_flight_end:function hidden (ha_tls_flight_end.end - ha_tls_flight_end)
align 16
ha_tls_flight_end:
    cmp     qword [rbx + httpasm_tls13_connection.flight], 0
    jne     ha_tls_flight_seal              ; (a tail call)
    xor     eax, eax
    ret
.end:

; ha_tls_flight_seal: the open record (.flight octets of content at .output_end + 5) sealed in
; place under .write as a handshake record -> eax = 0, or -INTERNAL_ERROR when the key refuses
; (its record limit, which no handshake reaches). (M4 step 3) A QUIC connection's: the chunk's
; header written before its content (the write level, 0x0303, the octets), nothing sealed.
align 16
ha_tls_flight_seal:
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jnz     .quic
    sub     rsp, 24                         ; [rsp]: seal's 7th argument (8 + 24: aligned)
    mov     r9, [rbx + httpasm_tls13_connection.output]
    add     r9, [rbx + httpasm_tls13_connection.output_end]
    mov     rax, [rbx + httpasm_tls13_connection.output_capacity]
    sub     rax, [rbx + httpasm_tls13_connection.output_end]
    mov     [rsp], rax
    lea     rdi, [rbx + httpasm_tls13_connection.write]
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    lea     rdx, [r9 + HTTPASM_TLS_RECORD_HEADER]   ; the content, where the record carries it
    mov     rcx, [rbx + httpasm_tls13_connection.flight]
    xor     r8d, r8d                        ; no padding
    call    httpasm_tls13_seal
    test    rax, rax
    js      .refused
    add     [rbx + httpasm_tls13_connection.output_end], rax
    mov     qword [rbx + httpasm_tls13_connection.flight], 0
    xor     eax, eax
    add     rsp, 24
    ret
.refused:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    add     rsp, 24
    ret
.quic:
    mov     rdi, [rbx + httpasm_tls13_connection.output]
    add     rdi, [rbx + httpasm_tls13_connection.output_end]
    movzx   ecx, byte [rax + QS_WRITE]
    mov     [rdi], cl                       ; the level, in a record type's place
    mov     word [rdi + 1], 0x0303
    mov     rax, [rbx + httpasm_tls13_connection.flight]   ; (TE_QUIC_CHUNK at most: 16 bits)
    mov     ecx, eax
    xchg    cl, ch
    mov     [rdi + 3], cx
    add     rax, HTTPASM_TLS_RECORD_HEADER
    add     [rbx + httpasm_tls13_connection.output_end], rax
    mov     qword [rbx + httpasm_tls13_connection.flight], 0
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; ha_tls_set_read / ha_tls_set_write: rbx = the connection, rsi = a traffic secret
;   (.hash_length octets): the peer's (read) or our (write) records protected from now under its
;   key and IV (7.3), sequence 0, with TF_READ_KEY / TF_WRITE_KEY set. Every write key takes the
;   peer's record_size_limit (RFC 8449 4: TLSInnerPlaintext's octets at most, protected records
;   only), so each later key (the application's, a KeyUpdate's) keeps it. Clobbers the
;   caller-saved registers.
;   (M4 step 3) edx = the QUIC level the secret opens (HTTPASM_QUIC_EARLY, _HANDSHAKE,
;   _APPLICATION): on a QUIC connection no record key is made - ha_tls_quic_install keeps the
;   secret for that level and direction for httpasm_tls13_quic_secret, and the level becomes the
;   one CRYPTO data is read at (set_read) or our handshake bytes go at (set_write). A record
;   connection ignores edx.
; -----------------------------------------------------------------------------
global ha_tls_set_read:function hidden (ha_tls_set_read.end - ha_tls_set_read)
align 16
ha_tls_set_read:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic
    sub     rsp, 8
    mov     rdx, rsi                        ; record_key_init(key, suite, secret)
    movzx   esi, word [rbx + httpasm_tls13_connection.suite]
    lea     rdi, [rbx + httpasm_tls13_connection.read]
    call    httpasm_tls13_record_key_init
    or      dword [rbx + httpasm_tls13_connection.flags], TF_READ_KEY
    add     rsp, 8
    ret
.quic:
    xor     ecx, ecx                        ; the peer's direction
    jmp     ha_tls_quic_install             ; (a tail call)
.end:

global ha_tls_set_write:function hidden (ha_tls_set_write.end - ha_tls_set_write)
align 16
ha_tls_set_write:
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic
    sub     rsp, 8
    mov     rdx, rsi
    movzx   esi, word [rbx + httpasm_tls13_connection.suite]
    lea     rdi, [rbx + httpasm_tls13_connection.write]
    call    httpasm_tls13_record_key_init
    or      dword [rbx + httpasm_tls13_connection.flags], TF_WRITE_KEY
    movzx   eax, word [rbx + httpasm_tls13_connection.peer_limit]
    test    eax, eax
    jz      .unlimited
    mov     [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit], eax
.unlimited:
    add     rsp, 8
    ret
.quic:
    mov     ecx, 1                          ; our direction
    jmp     ha_tls_quic_install             ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_tls_quic_install: rbx = a QUIC connection, rsi = a traffic secret (.hash_length octets),
;   edx = its level (HTTPASM_QUIC_EARLY .. _APPLICATION), ecx = 0 the peer's, 1 ours: the secret
;   kept in the QUIC span's slot for that level and direction (QS_SECRETS: (level - 1) * 96 +
;   direction * 48; the slot's rest zeroed), with the suite it is the key of (.suite: the
;   session's for 0-RTT, which ha_tls_client_early sets for the early secret's making), its
;   QS_HAVE bit set, and the level the direction's current one (QS_READ, QS_WRITE: CRYPTO data
;   read and written at it from now; RFC 9001 4.1.3-4.1.4). TF_READ_KEY or TF_WRITE_KEY set as a
;   record key's would be: the roles read them as "the keys are in use". The secret is copied
;   whole, with no branch on it; the caller wipes its own copy as it does. A secret installed
;   again at its level (a client's handshake key after its EncryptedExtensions or Finished,
;   which a record client installs then and QUIC's at the ServerHello) is the same secret:
;   rewritten, nothing else changes. A level outside 1..3 is the caller's bug and never comes:
;   every call site names its own. Clobbers rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
; -----------------------------------------------------------------------------
global ha_tls_quic_install:function hidden (ha_tls_quic_install.end - ha_tls_quic_install)
align 16
ha_tls_quic_install:
    mov     r8, [rbx + httpasm_tls13_connection.quic]
    mov     r11d, ecx                       ; the direction
    lea     r9d, [rdx - 1]
    lea     r9d, [r9 * 2 + r11]             ; the slot's index: (level - 1) * 2 + direction
    imul    eax, r9d, 48
    lea     rdi, [r8 + QS_SECRETS + rax]
    movzx   r10d, byte [rbx + httpasm_tls13_connection.hash_length]
    mov     ecx, r10d
    rep     movsb                           ; the secret
    mov     ecx, 48
    sub     ecx, r10d
    xor     eax, eax
    rep     stosb                           ; the slot's rest (a SHA-256 secret's 16)
    movzx   eax, word [rbx + httpasm_tls13_connection.suite]
    mov     [r8 + QS_SUITES + r9 * 2], ax
    mov     ecx, r9d
    mov     eax, 1
    shl     eax, cl
    or      [r8 + QS_HAVE], al
    mov     [r8 + QS_READ + r11], dl        ; QS_READ or QS_WRITE (it follows QS_READ)
    mov     eax, TF_READ_KEY
    mov     ecx, TF_WRITE_KEY
    test    r11d, r11d
    cmovnz  eax, ecx
    or      [rbx + httpasm_tls13_connection.flags], eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_fail: rbx = the connection, esi = an alert: the connection fails with it. The alert goes
;   out fatal (6: every error alert), sealed under .write when there is one and plaintext before,
;   into the output's reserve; an open flight record is dropped unsent; then the connection
;   forgets its secrets (ha_tls_forget). A client failing between the ServerHello and its second
;   flight - its handshake key on (A.1's note: it SHOULD rekey before such an alert), its one
;   change_cipher_spec not out yet - sends the change_cipher_spec first (M2 step 6c): Appendix
;   E.4 puts it before the client's first protected record, and a compatibility-mode peer may
;   read none before it (BoGo's runner does not: it took our protected alert for a bad
;   change_cipher_spec). Both fit the reserve (6 + 24 of TE_ALERT_RESERVE's 64 octets). After
;   our close_notify (TF_CLOSED) nothing goes, the alert neither: 6.1's close_notify tells the
;   peer "the sender will not send any more messages on this connection", and an error alert is
;   one (M2 step 6f: the tls_post fuzzer found the alert sealed after it); the failure is the
;   caller's to see (the event, the state) all the same. A connection already failed stays as it
;   was (its first alert is the one reported). Clobbers the caller-saved registers.
;   (M4 step 3) A QUIC connection sends no alert (RFC 9001 4.8: QUIC carries the error in its
;   CONNECTION_CLOSE, which httpasm_tls13_quic_receive's event names): esi may then also be one
;   of TE_QUIC's transport errors, kept in .alert as given. Nor does anything it had queued go:
;   the output is emptied, so httpasm_tls13_quic_output answers nothing from the failure on - a
;   hello or a flight made before the failure was found (a server's, for a ClientHello with
;   octets after it) would only reach a peer QUIC is about to close the connection on. (The
;   first QUIC tests found such a flight still queued after the failure.)
; -----------------------------------------------------------------------------
align 16
ha_tls_fail:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .already
    sub     rsp, 24                         ; [rsp]: the alert's two octets (8 + 24: aligned)
    mov     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    mov     [rbx + httpasm_tls13_connection.alert], esi
    mov     qword [rbx + httpasm_tls13_connection.flight], 0
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .quic                           ; QUIC: no alert goes, the event carries the error
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .forget                         ; our close_notify went: no message after it (6.1)
    mov     byte [rsp], 2                   ; AlertLevel fatal
    mov     [rsp + 1], sil
    mov     eax, [rbx + httpasm_tls13_connection.flags]
    and     eax, TF_CLIENT | TF_WRITE_KEY | TF_CCS_SENT
    cmp     eax, TF_CLIENT | TF_WRITE_KEY
    jne     .alert                          ; a server, a client in the clear, or its CCS out
    mov     esi, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    lea     rdx, [rel te_ccs]
    mov     ecx, 1
    mov     r8d, 1                          ; (the reserve: the alert's room is left after it)
    call    ha_tls_out_plain
    test    eax, eax
    jnz     .alert                          ; no room even in the reserve: the alert alone
    or      dword [rbx + httpasm_tls13_connection.flags], TF_CCS_SENT
.alert:
    mov     esi, HTTPASM_TLS_CONTENT_ALERT
    mov     rdx, rsp
    mov     ecx, 2
    mov     r8d, 1                          ; the reserve is the alert's
    call    ha_tls_out_record               ; (no room or no key that can seal: nothing goes;
                                            ; the connection ends all the same)
.forget:
    call    ha_tls_forget                   ; (the alert sealed: no key is needed again)
    add     rsp, 24
.already:
    ret
.quic:
    ; (M4 step 3) QUIC: everything queued dropped, the span starting over at its front (what
    ; httpasm_tls13_quic_output_done leaves when all is taken)
    xor     eax, eax
    mov     [rbx + httpasm_tls13_connection.output_start], rax
    mov     [rbx + httpasm_tls13_connection.output_end], rax
    jmp     .forget

; -----------------------------------------------------------------------------
; ha_tls_forget: rbx = a connection that just failed (by our alert, the peer's, or client_init's
;   refusal): its secrets and keys are zeroed at once, as RFC 9846 6 has it ("Servers and
;   clients MUST forget the secret values and keys established in failed connections", the PSKs
;   of session tickets SHOULD go too), rather than whenever the caller wipes the connection.
;   Gone: the key schedule's secrets (.secret through .resumption: handshake or master secret,
;   the traffic secrets, exporter and resumption secrets), both record keys (an alert of ours is
;   sealed and queued before this runs), a client's session PSK (a TLS 1.2 session's master
;   secret, M3 step 9), a TLS 1.2 server's ECDHE private parts (.kex_private), the tickets it
;   kept for sessions (none can be saved from a failed connection), the ECH span's HPKE context,
;   and a client's shares' private parts (its peer span, until the server's Certificate puts the
;   chain there).
;   Kept: what the caller may still read - the state and alert, the queued output, the peer's
;   chain, a rejected ECH's retry configs. Every call answers the failure from now on, so nothing
;   reads what went. (M2 step 6: before it, a failed connection kept its keys until the wipe.)
;   (M4 step 3) A QUIC connection's span loses its secrets and their suites too (QS_SECRETS up
;   to QS_HAVE, the bits with them): httpasm_tls13_quic_secret answers 0 after a failure; the
;   transport parameters, public, stay.
;   A leaf: clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
global ha_tls_forget:function hidden (ha_tls_forget.end - ha_tls_forget)
align 16
ha_tls_forget:
    xor     eax, eax
    lea     rdi, [rbx + httpasm_tls13_connection.secret]
    mov     ecx, httpasm_tls13_connection.resumption + 48 - httpasm_tls13_connection.secret
    rep     stosb
    lea     rdi, [rbx + httpasm_tls13_connection.read]
    mov     ecx, httpasm_tls13_connection.write + httpasm_tls13_record_key_size - httpasm_tls13_connection.read
    rep     stosb
    mov     rdi, [rbx + httpasm_tls13_connection.quic]
    test    rdi, rdi
    jz      .quicless
    mov     ecx, QS_HAVE + 1                ; the secrets, their suites, the bits that held them
    rep     stosb
.quicless:
    lea     rdi, [rbx + httpasm_tls13_connection.psk]
    mov     ecx, 48
    rep     stosb
    lea     rdi, [rbx + httpasm_tls13_connection.kex_private]   ; (M3 step 9) a TLS 1.2 server's
    mov     ecx, 72                                             ; ECDHE private parts
    rep     stosb
    mov     [rbx + httpasm_tls13_connection.tickets_pending], eax
    lea     rdi, [rbx + httpasm_tls13_connection.tickets]
    mov     ecx, HTTPASM_TLS_TICKETS_PENDING * httpasm_tls13_pending_size
    rep     stosb
    ; the ECH span's head is its HPKE context (a server's: the first hello's, kept for a second;
    ; a client's: its sender's); the areas after it (the inner hello, a rejection's retry
    ; configs) are no keys and stay for the caller
    mov     rdi, [rbx + httpasm_tls13_connection.ech]
    test    rdi, rdi
    jz      .peer
    mov     ecx, httpasm_hpke_context_size
    rep     stosb
.peer:
    ; a client's peer span holds its shares' private parts from client_init to the ServerHello,
    ; then the server's chain once its Certificate came (TF_PEER_CHAIN: kept); a server's holds
    ; the client's chain alone
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jnz     .done
    mov     rdi, [rbx + httpasm_tls13_connection.peer]
    test    rdi, rdi
    jz      .done
    mov     rcx, [rbx + httpasm_tls13_connection.peer_capacity]
    rep     stosb
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_key_update_send: rbx = the connection, esi = request_update (0 or 1): our KeyUpdate
;   (4.7.3), sealed under the current write key, then our next application traffic secret and
;   key (7.2: "traffic upd"); the old secret is overwritten. -> eax = 0, or -1 when the record did
;   not fit or the epoch is spent (nothing changed). Clobbers the caller-saved registers.
;   tls/client.asm calls it before a post-handshake answer whose records could pass AES-GCM's
;   limit (5.5).
;   (M2 step 6, 4.7.3) Two rules of the sender's: one update_requested outstanding at most - a
;   request while our last one is unanswered (TF_UPDATE_ASKED, until the peer's KeyUpdate comes)
;   goes as update_not_requested, our keys moving all the same; and no more than TE_EPOCH_MAX
;   updates (.write_epoch) - past it nothing is sent, and every caller then stops as it does for
;   a full output (send takes nothing more, the AES-GCM limit standing).
; -----------------------------------------------------------------------------
global ha_tls_key_update_send:function hidden (ha_tls_key_update_send.end - ha_tls_key_update_send)
align 16
ha_tls_key_update_send:
    push    r12
    sub     rsp, 64                         ; [rsp]: the message; [rsp + 16]: the next secret
    mov     rax, TE_EPOCH_MAX
    cmp     [rbx + httpasm_tls13_connection.write_epoch], rax
    jae     .refused                        ; (4.7.3-8: the epoch never passes 2^48 - 1)
    test    esi, esi
    jz      .request_known
    test    dword [rbx + httpasm_tls13_connection.flags], TF_UPDATE_ASKED
    jz      .request_known
    xor     esi, esi                        ; our last request unanswered: not another (4.7.3)
.request_known:
    mov     dword [rsp], 0x01000018         ; KeyUpdate (24), length 1: 18 00 00 01
    mov     [rsp + 4], sil
    mov     esi, HTTPASM_TLS_CONTENT_HANDSHAKE
    mov     rdx, rsp
    mov     ecx, 5
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .refused
    lea     r12, [rbx + httpasm_tls13_connection.server_secret]  ; ours, by role
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .ours
    lea     r12, [rbx + httpasm_tls13_connection.client_secret]
.ours:
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    mov     rsi, r12
    lea     rdx, [rsp + 16]
    call    httpasm_tls13_update_secret
    lea     rsi, [rsp + 16]
    mov     rdi, r12
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    rep     movsb
    lea     rdi, [rsp + 16]                 ; the copy wiped
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    mov     rsi, r12
    call    ha_tls_set_write
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_UPDATE_OWED
    inc     qword [rbx + httpasm_tls13_connection.write_epoch]
    cmp     byte [rsp + 4], 0               ; (the message's request_update, as it went)
    je      .sent
    or      dword [rbx + httpasm_tls13_connection.flags], TF_UPDATE_ASKED
.sent:
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, 64
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_message: rbx = the connection, rsi = a whole handshake message (header and body), rdx =
;   its octets -> eax = TM_* flags, or minus an alert. Before the handshake completes, the role
;   reads it (tls/server.asm, tls/client.asm); after, the messages either side may get:
;   KeyUpdate (4.7.3) here, the server's post-handshake authentication's (the client's answer to
;   our CertificateRequest: tls/server.asm, which refuses whatever else comes), and the client's
;   NewSessionTicket and post-handshake CertificateRequest (tls/client.asm, likewise).
; -----------------------------------------------------------------------------
align 16
ha_tls_message:
    ; (M3 step 9) TLS 1.2: every message is its role's, before the handshake completes and after
    ; (tls/server12.asm refuses a renegotiation's ClientHello; no KeyUpdate exists in TLS 1.2, nor
    ; post-handshake authentication: whatever else comes is unexpected_message there)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jz      .tls13
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      ha_tls12_server_message         ; (a tail call)
    jmp     ha_tls12_client_message         ; (a tail call: M3 step 9c)
.tls13:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    je      .post
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0  ; a handshake message is progress
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     ha_tls_client_message           ; (a tail call: the client's machine, 4d)
    jmp     ha_tls_server_message           ; (a tail call)
.post:
    cmp     byte [rsi], HTTPASM_TLS_KEY_UPDATE
    je      .key_update
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     ha_tls_client_message           ; (a tail call: it counts what it ignores itself)
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0  ; (an answer's message is progress)
    jmp     ha_tls_server_message           ; (a tail call: CONNECTED's messages, 4.7.2)
.key_update:
    ; (M4 step 3) QUIC has no TLS KeyUpdate (RFC 9001 6: "Endpoints MUST treat the receipt of a
    ; TLS KeyUpdate message as a connection error of type 0x010a, equivalent to a fatal TLS alert
    ; of unexpected_message"): QUIC's key phase bit updates the keys (quic/quic_protect.asm)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .unexpected
    ; inside the client's answer to our request a KeyUpdate is a message of another type, which
    ; may not come between its Certificate, CertificateVerify and Finished (4.7.2-1#5)
    cmp     dword [rbx + httpasm_tls13_connection.auth_state], TA_CV
    jae     .unexpected
    push    r12
    push    r13
    sub     rsp, 56                         ; [rsp]: the next secret (two pushes + 56: aligned)
    lea     rdi, [rsi + 4]
    lea     rsi, [rdx - 4]
    call    httpasm_tls13_key_update_read
    test    eax, eax
    js      .key_done
    mov     r12d, eax                       ; request_update
    inc     dword [rbx + httpasm_tls13_connection.ignored]  ; KeyUpdates bring the caller nothing:
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX  ; a flood is refused
    ja      .key_unexpected
    ; the peer's application traffic secret moves on (7.2): the client's, to a server
    lea     r13, [rbx + httpasm_tls13_connection.client_secret]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .peer
    lea     r13, [rbx + httpasm_tls13_connection.server_secret]
.peer:
    movzx   edi, byte [rbx + httpasm_tls13_connection.hash]
    mov     rsi, r13
    mov     rdx, rsp
    call    httpasm_tls13_update_secret
    mov     rdi, r13
    mov     rsi, rsp
    movzx   ecx, byte [rbx + httpasm_tls13_connection.hash_length]
    rep     movsb
    mov     rdi, rsp                        ; the copy wiped
    xor     eax, eax
    mov     ecx, 48
    rep     stosb
    mov     rsi, r13
    call    ha_tls_set_read
    ; the peer's KeyUpdate answers ours, if we asked: another request of ours may go (4.7.3)
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_UPDATE_ASKED
    test    r12d, r12d
    jz      .key_changed
    ; update_requested: ours is owed (4.7.3: before our next application data at the latest) -
    ; unless our epoch is spent, when the request is ignored (4.7.3-8: no KeyUpdate past 2^48 - 1,
    ; and a debt that could never be paid would hold every send back)
    mov     rax, TE_EPOCH_MAX
    cmp     [rbx + httpasm_tls13_connection.write_epoch], rax
    jae     .key_changed
    ; one answer for the requests that come while we send no data (4.7.3: an implementation
    ; "which receives multiple KeyUpdates while it is silent [responds] with a single update";
    ; BoGo's KeyUpdate-Requested sends five, then data, and refuses a second answer): answered
    ; already since our last data, this request shares that answer - our next data still goes
    ; under a key newer than all of them, which is what a request asks for (4.7.3: ours "prior
    ; to sending its next Application Data record")
    bt      dword [rbx + httpasm_tls13_connection.flags], TFB_UPDATE_ANSWERED
    jc      .key_changed
    or      dword [rbx + httpasm_tls13_connection.flags], TF_UPDATE_OWED
    ; and it goes now, not with our next data (M2 step 6d): a peer that waits for our KeyUpdate
    ; before it goes on - tlsfuzzer's request split around its KeyUpdate, the rest sent only once
    ; ours came - was never answered by a server waiting for that rest. Kept owed, for the next
    ; send to pay first: an output without room for the record (ha_tls_key_update_send's -1,
    ; nothing changed), or our close_notify sent (nothing goes after it, 6.1)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .key_changed
    xor     esi, esi                        ; update_not_requested
    call    ha_tls_key_update_send          ; (clears TF_UPDATE_OWED when it went)
    test    eax, eax
    jnz     .key_changed
    bts     dword [rbx + httpasm_tls13_connection.flags], TFB_UPDATE_ANSWERED
.key_changed:
    mov     eax, TM_BOUNDARY                ; the key changed: the KeyUpdate ends its record (5.1)
.key_done:
    add     rsp, 56
    pop     r13
    pop     r12
    ret
.key_unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .key_done
.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    ret

; -----------------------------------------------------------------------------
; ha_tls_handshake: rbx = the connection, rsi = a record's handshake octets, rdx = their count
;   (> 0) -> eax = the TM_* flags of the messages they completed, or minus an alert. A message
;   whole in the record is read in place; one that goes on past it is gathered into the
;   reassembly span, its length checked against the span as soon as its header is whole (and
;   checked for whole ones too, so a message's fate does not depend on the peer's record cuts).
;   Nothing may follow, in the same record, a message that must end its record (TM_BOUNDARY:
;   5.1's key change). Clobbers the caller-saved registers.
;   (M4 step 3) A QUIC connection's "record" is one call's CRYPTO data at one level: the same
;   rule is RFC 9001 4.1.3's "When TLS provides keys for a higher encryption level, if there is
;   data from a previous encryption level that TLS has not consumed, this MUST be treated as a
;   connection error of type PROTOCOL_VIOLATION" - the octets after the message that moved the
;   level on are such data (TE_QUIC_VIOLATION, not unexpected_message).
; -----------------------------------------------------------------------------
align 16
ha_tls_handshake:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rsi                        ; the octets left
    mov     r13, rdx
    xor     r14d, r14d                      ; the flags so far
.next:
    test    r13, r13
    jz      .flags
    test    r14d, TM_BOUNDARY
    jnz     .boundary                       ; octets after a key change, in its record (5.1)
    mov     rbp, [rbx + httpasm_tls13_connection.message_length]
    test    rbp, rbp
    jnz     .gather
    cmp     r13, 4
    jb      .begin                          ; not even the header here: gathered
    mov     eax, [r12]
    bswap   eax
    mov     ecx, eax
    shr     ecx, 24                         ; its type (for .too_long)
    and     eax, 0x00FFFFFF                 ; the body's length (uint24)
    lea     r15, [rax + 4]                  ; the message's octets
    cmp     r15, [rbx + httpasm_tls13_connection.message_capacity]
    ja      .too_long
    cmp     r15, r13
    ja      .begin                          ; it goes on in a later record
    mov     rsi, r12                        ; whole here: read in place
    mov     rdx, r15
    call    ha_tls_message
    test    eax, eax
    js      .done
    or      r14d, eax
    add     r12, r15
    sub     r13, r15
    jmp     .next
.begin:
    ; the start of a message that goes on past this record (its length, when its header is here,
    ; checked above): gathered
    mov     rdi, [rbx + httpasm_tls13_connection.message]
    mov     rsi, r12
    mov     rcx, r13
    rep     movsb
    mov     [rbx + httpasm_tls13_connection.message_length], r13
    jmp     .flags
.gather:
    ; rbp = octets gathered so far: first the header's four, then the rest of the message
    mov     rdi, [rbx + httpasm_tls13_connection.message]
    cmp     rbp, 4
    jae     .header
.header_octet:
    mov     al, [r12]
    mov     [rdi + rbp], al
    inc     rbp
    inc     r12
    dec     r13
    cmp     rbp, 4
    jae     .header
    test    r13, r13
    jnz     .header_octet
    mov     [rbx + httpasm_tls13_connection.message_length], rbp
    jmp     .flags
.header:
    mov     eax, [rdi]
    bswap   eax
    mov     ecx, eax
    shr     ecx, 24
    and     eax, 0x00FFFFFF
    lea     r15, [rax + 4]
    cmp     r15, [rbx + httpasm_tls13_connection.message_capacity]
    ja      .too_long
    mov     rcx, r15
    sub     rcx, rbp                        ; still wanted
    cmp     rcx, r13
    cmova   rcx, r13                        ; what this record has of it
    lea     rdi, [rdi + rbp]
    mov     rsi, r12
    add     r12, rcx
    sub     r13, rcx
    add     rbp, rcx
    rep     movsb
    cmp     rbp, r15
    jb      .partial
    mov     qword [rbx + httpasm_tls13_connection.message_length], 0
    mov     rsi, [rbx + httpasm_tls13_connection.message]
    mov     rdx, r15
    call    ha_tls_message
    test    eax, eax
    js      .done
    or      r14d, eax
    jmp     .next
.partial:
    mov     [rbx + httpasm_tls13_connection.message_length], rbp
.flags:
    mov     eax, r14d
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.too_long:
    ; A settled connection (ha_tls_settle) has no room for a message that it would refuse in any case: it is refused for what it
    ; is, as it would be with the room - every type but KeyUpdate is unexpected there, and no KeyUpdate is so long. (QUIC has none
    ; at all: RFC 9001 6.)
    cmp     qword [rbx + httpasm_tls13_connection.message_capacity], TE_SETTLED_MESSAGE
    jne     .oversized
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .unexpected
    cmp     ecx, HTTPASM_TLS_KEY_UPDATE
    jne     .unexpected
    mov     eax, -HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .done
.oversized:
    mov     eax, -HTTPASM_TLS_ALERT_ILLEGAL_PARAMETER   ; (OpenSSL's and BoringSSL's answer to an
    jmp     .done                                       ; excessive message size)
.boundary:
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      .unexpected
    movzx   ecx, byte [rax + QS_READ]
    cmp     cl, [rax + QS_INPUT]
    je      .unexpected                     ; the level stayed (a retry's hello): TLS's rule
    mov     eax, -TE_QUIC_VIOLATION         ; QUIC: data left at a level the keys moved past
    jmp     .done
.unexpected:
    mov     eax, -HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .done

; -----------------------------------------------------------------------------
; int64_t httpasm_tls13_receive(httpasm_tls13_connection *c, uint8_t *in, size_t length,
;                               httpasm_tls13_event *event)
;   Takes the record at the start of in[0..length) (the file's header has the rules): returns its
;   octets, consumed, with *event saying what it brought (NONE, CONNECTED, DATA with the
;   plaintext in place in `in`, CLOSED); 0 when no whole record is there yet (nothing consumed,
;   *event NONE); or -1 when the connection failed (*event FAILED with the alert and, when the
;   peer sent it, HTTPASM_TLS_EVENT_PEER; ours is queued in the output). After a failure every
;   call answers -1 and the same event. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_receive:function (httpasm_tls13_receive.end - httpasm_tls13_receive)
align 16
httpasm_tls13_receive:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 24                         ; [rsp]: the inner content type (six pushes + 24: aligned)
    mov     rbx, rdi
    mov     r12, rsi                        ; the record
    mov     r13, rdx
    mov     r14, rcx                        ; the event
    xor     eax, eax
    mov     [r14], rax                      ; NONE, until a record says otherwise
    mov     [r14 + 8], rax
    mov     [r14 + 16], rax
    mov     [r14 + 24], rax
    ; a TICKET event's tickets lie in the input the last call was given: no longer ours to read
    ; (httpasm_tls13_session_save answers 0 for them from here on)
    mov     dword [rbx + httpasm_tls13_connection.tickets_pending], 0
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .failed
    ; (M4 step 3) a QUIC connection reads no records - its CRYPTO data comes through
    ; httpasm_tls13_quic_receive: this call is the caller's bug, and fails it (internal_error)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .internal
    ; An unknown content type is refused at its first octet (5.1: unexpected_message), not once
    ; the length its header announces is all here: a peer that does not speak TLS - an HTTP
    ; request in the clear on an HTTPS port, whose "GET /" reads as a length of 8,239 - learns
    ; so at once instead of waiting on octets it will never send (M2 step 5). After the peer's
    ; close_notify every record is ignored, unknown ones too (6.1): judged below as before.
    test    r13, r13
    jz      .typed
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CLOSED
    jnz     .typed
    movzx   eax, byte [r12]
    sub     eax, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    cmp     eax, HTTPASM_TLS_CONTENT_APPLICATION_DATA - HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    ja      .unexpected                     ; (20 to 23 are the types TLS 1.3 has)
.typed:
    mov     rdi, r12
    mov     rsi, r13
    ; (M3 step 9) a TLS 1.2 peer's protected records keep their own type and are framed by TLS
    ; 1.2's bound, 2^14 + 2048 octets of any type (RFC 5246 6.2.3; httpasm_tls12_open holds the
    ; plaintext to 2^14); before its keys, TLS 1.3's framing is TLS 1.2's plaintext rule (6.2.1)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jz      .frame13
    test    dword [rbx + httpasm_tls13_connection.flags], TF_READ_KEY
    jz      .frame13
    call    httpasm_tls12_record_length
    jmp     .framed
.frame13:
    call    httpasm_tls_record_length
.framed:
    test    rax, rax
    jz      .done                           ; not whole yet (rax 0)
    js      .alert_answer                   ; record_overflow
    mov     r13, rax                        ; the record's octets: what is consumed
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CLOSED
    jnz     .consumed                       ; after the peer's close_notify: ignored (6.1)
    movzx   eax, byte [r12]
    cmp     eax, HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC
    je      .ccs
    test    dword [rbx + httpasm_tls13_connection.flags], TF_READ_KEY
    jnz     .protected
    lea     rsi, [r12 + HTTPASM_TLS_RECORD_HEADER]
    lea     rdx, [r13 - HTTPASM_TLS_RECORD_HEADER]
    cmp     eax, HTTPASM_TLS_CONTENT_ALERT
    je      .alert
    cmp     eax, HTTPASM_TLS_CONTENT_HANDSHAKE
    je      .plain_handshake
    cmp     eax, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    jne     .unexpected                     ; an unknown type (refused at its first octet since
                                            ; M2 step 5: this compare is the dispatch's last word)
    ; a protected record while we read plaintext: early data the client sent before our
    ; HelloRetryRequest reached it, rejected and skipped by its outer type (4.3.10), up to the
    ; bound; any other is unexpected
    test    dword [rbx + httpasm_tls13_connection.flags], TF_SKIP_EARLY
    jz      .unexpected
    jmp     .skip_early
.plain_handshake:
    test    rdx, rdx
    jz      .unexpected                     ; no handshake record is empty (5.1)
    jmp     .handshake
.protected:
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .open12
    cmp     eax, HTTPASM_TLS_CONTENT_ALERT
    jne     .open
    ; a plaintext alert under the peer's keys: a peer that failed before it had its keys, until
    ; the handshake completes (Appendix A.1's note); none after. Equality, not order: the
    ; client's states lie above CONNECTED (FAILED never reaches here: the call's start answers it)
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    je      .unexpected
    lea     rsi, [r12 + HTTPASM_TLS_RECORD_HEADER]
    lea     rdx, [r13 - HTTPASM_TLS_RECORD_HEADER]
    jmp     .alert
.open:
    cmp     eax, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    jne     .unexpected                     ; a plaintext record of any other type (5.2)
    lea     rdi, [rbx + httpasm_tls13_connection.read]
    mov     rsi, r12
    mov     rdx, r13
    mov     rcx, rsp
    call    httpasm_tls13_open
    test    rax, rax
    js      .open_failed
    and     dword [rbx + httpasm_tls13_connection.flags], ~TF_SKIP_EARLY  ; one opened: the early
                                            ; data, if any, is behind us (4.3.10)
    lea     rsi, [r12 + HTTPASM_TLS_RECORD_HEADER]
    mov     rdx, rax                        ; the content's octets
    movzx   eax, byte [rsp]
    cmp     eax, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    je      .data
    ; a handshake message's octets or an alert, opened under a secret key: the protocol's own
    ; messages, which the peer wrote and both ends hash into the transcript, and which the
    ; engine parses and acts on. Application data (above) stays secret: it is the caller's, and
    ; the engine only hands it over, never branching on it.
    HA_DECLASSIFY_MEM rsi, rdx              ; (public by design: the peer's messages)
    cmp     eax, HTTPASM_TLS_CONTENT_ALERT
    je      .alert
    cmp     eax, HTTPASM_TLS_CONTENT_HANDSHAKE
    jne     .unexpected                     ; a protected change_cipher_spec, or another type (5)
    test    rdx, rdx
    jz      .unexpected
    jmp     .handshake
.open12:
    ; (M3 step 9) TLS 1.2 under the peer's key (its ChangeCipherSpec came): every record keeps its
    ; type outside (RFC 5246 6.2.3.3), the additional data covering it - an alert, a handshake
    ; message (Finished, or a renegotiation's hello) or application data. A type below the alert's
    ; never comes here - the first octet's check refused all but 20 to 23, and 20 went to .ccs -
    ; so this compare is a guard on that dispatch, not a path (tests/coverage/unreachable.tsv)
    cmp     eax, HTTPASM_TLS_CONTENT_ALERT
    jb      .unexpected
    lea     rdi, [rbx + httpasm_tls13_connection.read]
    mov     rsi, r12
    mov     rdx, r13
    lea     rcx, [rsp + 8]                  ; (the plaintext's place)
    call    httpasm_tls12_open
    test    rax, rax
    js      .alert_answer                   ; (no early data to skip in TLS 1.2: any refusal ends it)
    mov     rsi, [rsp + 8]
    mov     rdx, rax                        ; the plaintext's octets
    movzx   eax, byte [r12]
    cmp     eax, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    je      .data
    HA_DECLASSIFY_MEM rsi, rdx              ; (public by design: the peer's alert or message)
    cmp     eax, HTTPASM_TLS_CONTENT_ALERT
    je      .alert
    test    rdx, rdx
    jz      .unexpected                     ; (an empty handshake record: RFC 5246 6.2.1)
    jmp     .handshake
.open_failed:
    ; rejected early data: records the handshake key cannot open are dropped, up to a bound
    cmp     rax, -HTTPASM_TLS_ALERT_BAD_RECORD_MAC
    jne     .alert_answer
    test    dword [rbx + httpasm_tls13_connection.flags], TF_SKIP_EARLY
    jz      .alert_answer
.skip_early:
    ; a rejected early record dropped (4.3.10): its content - the record less its header, inner
    ; type and tag, padding included (it cannot be told apart), 1 at least so empty junk is
    ; bounded too - counted against the larger of TE_EARLY_MAX and our max_early_data (4.3.10:
    ; "up to the configured max_early_data_size"; OpenSSL counts so): a client sending what its
    ; ticket allows is never cut off when we reject it. Only a server sets TF_SKIP_EARLY, so the
    ; configuration is a server's.
    lea     rax, [r13 - HTTPASM_TLS_RECORD_HEADER - 1 - HTTPASM_TLS_TAG]
    mov     ecx, 1
    test    rax, rax
    cmovle  rax, rcx
    add     [rbx + httpasm_tls13_connection.skipped], rax
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     eax, [rax + httpasm_tls13_server_config.max_early_data]
    mov     ecx, TE_EARLY_MAX
    cmp     eax, ecx
    cmovb   eax, ecx
    cmp     [rbx + httpasm_tls13_connection.skipped], rax
    ja      .unexpected                     ; (4.3.10: more than the bound, unexpected_message)
    jmp     .consumed
.data:
    ; application data: once the handshake completed, or a server's accepted 0-RTT (4e) before
    ; the client's EndOfEarlyData (the EARLY_DATA event: the caller must treat it as replayable)
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_WAIT_EOED
    je      .early
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .unexpected
    cmp     qword [rbx + httpasm_tls13_connection.message_length], 0
    jne     .unexpected                     ; inside a handshake message (5.1: no interleaving)
    cmp     dword [rbx + httpasm_tls13_connection.auth_state], TA_CV
    jae     .unexpected                     ; inside the client's answer to our post-handshake
                                            ; request, between its messages (4.7.2-1#5)
    test    rdx, rdx
    jz      .nothing                        ; an empty record (5.4 allows it): counted
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_DATA
    mov     [r14 + httpasm_tls13_event.data], rsi
    mov     [r14 + httpasm_tls13_event.length], rdx
    jmp     .consumed
.early:
    ; 0-RTT data (4.3.10): between messages only (5.1), its content counted against the
    ; allowance - past it, unexpected_message (4.7.1: a server receiving more than
    ; max_early_data_size SHOULD end the connection so); padding and the type octet do not count
    cmp     qword [rbx + httpasm_tls13_connection.message_length], 0
    jne     .unexpected
    mov     eax, [rbx + httpasm_tls13_connection.early_count]
    add     rax, rdx
    mov     ecx, [rbx + httpasm_tls13_connection.early_limit]
    cmp     rax, rcx
    ja      .unexpected
    mov     [rbx + httpasm_tls13_connection.early_count], eax
    test    rdx, rdx
    jz      .nothing                        ; an empty record (5.4): counted as one that brings nothing
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_EARLY_DATA
    mov     [r14 + httpasm_tls13_event.data], rsi
    mov     [r14 + httpasm_tls13_event.length], rdx
    jmp     .consumed
.ccs:
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .ccs12
    ; change_cipher_spec (Appendix E.4): plaintext, the one octet 0x01, after the first
    ; ClientHello and before the peer's Finished, between messages; dropped
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_START
    je      .unexpected
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_FINISHED
    jnz     .unexpected
    cmp     r13, HTTPASM_TLS_RECORD_HEADER + 1
    jne     .unexpected
    cmp     byte [r12 + HTTPASM_TLS_RECORD_HEADER], 1
    jne     .unexpected
    cmp     qword [rbx + httpasm_tls13_connection.message_length], 0
    jne     .unexpected
.nothing:
    inc     dword [rbx + httpasm_tls13_connection.ignored]
    cmp     dword [rbx + httpasm_tls13_connection.ignored], TE_IGNORED_MAX
    ja      .unexpected
    jmp     .consumed
.ccs12:
    ; (M3 step 9) TLS 1.2's ChangeCipherSpec (RFC 5246 7.1): the one octet 1, plaintext, between
    ; messages, where the role waits for it (a server after the client's ClientKeyExchange or
    ; CertificateVerify, a client after the server's last message before it): the peer's records
    ; are protected from the next one on, under the key the role made (.read). Anywhere else -
    ; a second one, one before the keys, one inside a message - unexpected_message (7.1: "if the
    ; ChangeCipherSpec message is received before the client key exchange..., unexpected_message")
    cmp     r13, HTTPASM_TLS_RECORD_HEADER + 1
    jne     .unexpected
    cmp     byte [r12 + HTTPASM_TLS_RECORD_HEADER], 1
    jne     .unexpected
    cmp     qword [rbx + httpasm_tls13_connection.message_length], 0
    jne     .unexpected
    mov     eax, [rbx + httpasm_tls13_connection.state]
    mov     ecx, TS12_WAIT_FINISHED
    cmp     eax, TS12_WAIT_CCS
    je      .ccs12_on
    mov     ecx, TC12_WAIT_FINISHED
    cmp     eax, TC12_WAIT_CCS
    jne     .unexpected
.ccs12_on:
    mov     [rbx + httpasm_tls13_connection.state], ecx
    or      dword [rbx + httpasm_tls13_connection.flags], TF_READ_KEY
    mov     dword [rbx + httpasm_tls13_connection.ignored], 0   ; (progress)
    jmp     .consumed
.handshake:
    ; (after our close_notify the peer's messages are still read: a KeyUpdate keeps its side's
    ; key moving, 6.1 closes one direction only)
    call    ha_tls_handshake
    test    eax, eax
    js      .alert_answer
    ; (M3 step 9) a TLS 1.2 renegotiation request refused (its warning queued: the connection goes
    ; on) is NONE's flag, for a caller to whom a renegotiation is an error of its own (HTTP/2: RFC
    ; 9113 9.2.1); it comes after the handshake alone, so no other TM_* bit comes beside it
    test    eax, TM_RENEGOTIATION
    jz      .renegotiation_known
    or      dword [r14 + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_RENEGOTIATION
.renegotiation_known:
    test    eax, TM_AUTHENTICATED
    jnz     .authenticated
    test    eax, TM_TICKET
    jnz     .ticket
    test    eax, TM_CONNECTED
    jz      .consumed
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_CONNECTED
    ; its flags (4e): a PSK taken; 0-RTT offered, then accepted or rejected
    xor     ecx, ecx
    mov     edx, [rbx + httpasm_tls13_connection.flags]
    test    edx, TF_RESUMED
    jz      .resumed_known
    or      ecx, HTTPASM_TLS_EVENT_RESUMED
.resumed_known:
    test    edx, TF_EARLY_OFFERED
    jz      .flags_set
    or      ecx, HTTPASM_TLS_EVENT_EARLY_REJECTED
    test    edx, TF_EARLY_ACCEPTED
    jz      .flags_set
    xor     ecx, HTTPASM_TLS_EVENT_EARLY_REJECTED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED
.flags_set:
    cmp     byte [rbx + httpasm_tls13_connection.verified], 0
    je      .verified_known
    or      ecx, HTTPASM_TLS_EVENT_VERIFIED ; (6f) the peer's chain validated: here, or behind
                                            ; the session or ticket resumed
.verified_known:
    ; (M3 step 9) a TLS 1.2 client's session, the server's NewSessionTicket kept since it came
    ; inside the handshake (tls/client12.asm made it pending as the server's Finished verified
    ; it): SESSION, the length 1 as a TICKET event counts. Never set otherwise - this call's
    ; start cleared what an earlier call left pending
    mov     eax, [rbx + httpasm_tls13_connection.tickets_pending]
    test    eax, eax
    jz      .session_known
    or      ecx, HTTPASM_TLS_EVENT_SESSION
    mov     [r14 + httpasm_tls13_event.length], rax
.session_known:
    mov     [r14 + httpasm_tls13_event.flags], ecx
    jmp     .consumed
.ticket:
    ; a client's NewSessionTicket(s) (4e): the event's length is how many this record brought,
    ; each httpasm_tls13_session_save's until the next call
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_TICKET
    mov     eax, [rbx + httpasm_tls13_connection.tickets_pending]
    mov     [r14 + httpasm_tls13_event.length], rax
    jmp     .consumed
.authenticated:
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_AUTHENTICATED
    ; (6f) whether the engine validated the chain this exchange brought (an empty one: not)
    xor     ecx, ecx
    cmp     byte [rbx + httpasm_tls13_connection.verified], 0
    je      .authenticated_flags
    mov     ecx, HTTPASM_TLS_EVENT_VERIFIED
.authenticated_flags:
    mov     [r14 + httpasm_tls13_event.flags], ecx
    jmp     .consumed
.alert:
    ; rsi, rdx = an alert's octets: exactly two (6: one alert to a record, whole). None at all is
    ; an alert record without a message, which 5.4 names unexpected_message (a protected one; a
    ; plaintext one is held to the same, as a handshake record of no octets is: 5.1); any other
    ; count is a message that does not parse (decode_error)
    test    rdx, rdx
    jz      .unexpected
    cmp     rdx, 2
    jne     .decode
    movzx   eax, byte [rsi + 1]
    test    eax, eax
    jz      .close_notify
    cmp     eax, HTTPASM_TLS_ALERT_USER_CANCELED
    je      .nothing                        ; a warning: close_notify follows it (6.1)
    ; (M3 step 9) TLS 1.2: an alert of level warning (1) is one (RFC 5246 7.2.2: no_renegotiation,
    ; a server's unrecognized_name before its ServerHello, ...): taken among the records that
    ; bring nothing (TE_IGNORED_MAX in a row); TLS 1.3's are all errors whatever their level (9846 6)
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .warning_level
    ; (9d) before the ServerHello the version is not settled: a client whose hello offered TLS
    ; 1.2 (T2_OFFERED) with no retry behind it (a HelloRetryRequest settled 1.3) may be talking
    ; to a TLS 1.2 server, whose warning-level unrecognized_name comes exactly here - a server
    ; that does not know the name may continue the handshake (RFC 6066 3), and the warning it
    ; sends first is only NOT RECOMMENDED there, so servers do send it before their ServerHello
    ; (BoringSSL and OpenSSL take one while no version is settled; BoGo SendSNIWarningAlert).
    ; The same rule as a HelloRequest there (tls/client.asm's .hello_request). Without TLS 1.2
    ; offered, or once a version is settled as 1.3, TLS 1.3's rule stands: an error alert
    cmp     dword [rbx + httpasm_tls13_connection.state], TC_WAIT_SH
    jne     .peer_failed
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_OFFERED
    jz      .peer_failed
    test    dword [rbx + httpasm_tls13_connection.flags], TF_RETRIED
    jnz     .peer_failed
.warning_level:
    cmp     byte [rsi], 1
    je      .nothing
.peer_failed:
    ; any other alert, unknown ones too, is an error alert whatever its level (6)
    mov     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    mov     [rbx + httpasm_tls13_connection.alert], eax
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_ALERT
    call    ha_tls_forget                   ; (6: a failed connection's secrets are forgotten)
    jmp     .failed
.close_notify:
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .peer_failed                    ; before the handshake completed: it failed
    or      dword [rbx + httpasm_tls13_connection.flags], TF_PEER_CLOSED
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_CLOSED
    jmp     .consumed
.decode:
    mov     esi, HTTPASM_TLS_ALERT_DECODE_ERROR
    jmp     .fail
.internal:
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    jmp     .fail
.unexpected:
    mov     esi, HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE
    jmp     .fail
.alert_answer:
    mov     esi, eax                        ; rax = minus an alert
    neg     esi
.fail:
    call    ha_tls_fail
.failed:
    mov     dword [r14 + httpasm_tls13_event.kind], HTTPASM_TLS_EVENT_FAILED
    mov     eax, [rbx + httpasm_tls13_connection.alert]
    ; (M4 step 3) a QUIC connection's event names the transport error to close with (RFC 9001
    ; 4.8): CRYPTO_ERROR + the alert, or a TE_QUIC error's own code (PROTOCOL_VIOLATION, ...)
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    je      .alert_named
    lea     ecx, [rax + HTTPASM_QUIC_CRYPTO_ERROR]
    test    eax, TE_QUIC
    cmovz   eax, ecx
    movzx   eax, ax                         ; (a TE_QUIC error's mark gone; an alert's sum < 2^16)
.alert_named:
    mov     [r14 + httpasm_tls13_event.alert], eax
    test    dword [rbx + httpasm_tls13_connection.flags], TF_PEER_ALERT
    jz      .ours
    mov     dword [r14 + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_PEER
.ours:
    mov     rax, -1
    jmp     .done
.consumed:
    mov     rax, r13
.done:
    add     rsp, 24
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls13_quic_receive(httpasm_tls13_connection *c, int level, uint8_t *data,
;                                    size_t length, httpasm_tls13_event *event)
;   (M4 step 3, RFC 9001 4.1.3) CRYPTO data of a QUIC connection: data[0..length), the next
;   octets of the peer's stream at `level`, in order (QUIC reassembles the frames and holds data
;   of a level TLS does not read yet). It must be the level TLS reads now - Initial until the
;   ServerHello (a client) or the ClientHello (a server), Handshake until the peer's Finished,
;   1-RTT after (tickets) - or the call is PROTOCOL_VIOLATION: data of an older level is past
;   what that level carried (4.1.3-10.2), of a newer one QUIC should have held. The octets go
;   through the record engine's reassembly as a handshake record's would (a message across calls
;   gathered in the span; whole ones read in place, so data is the caller's and may be written),
;   each complete message to the role, and octets left after one that moved the level on are
;   PROTOCOL_VIOLATION (ha_tls_handshake's boundary, 4.1.3-10.3). Returns length, all consumed,
;   with *event as httpasm_tls13_receive's - NONE, CONNECTED (with its flags), TICKET - or -1:
;   the connection failed, *event FAILED with .alert the QUIC error to close with: CRYPTO_ERROR
;   (0x0100) + the alert, or PROTOCOL_VIOLATION (0x0a), TRANSPORT_PARAMETER_ERROR (0x08). No
;   alert is ever queued (4.8), and the output is emptied (ha_tls_fail's QUIC rule: CONNECTION_CLOSE
;   alone goes). After a failure every call answers it again; length 0 consumes
;   nothing (0, NONE). A record connection given to this call fails, internal_error. After each
;   call, the caller takes what is queued (httpasm_tls13_quic_output) and the secrets that came
;   (httpasm_tls13_quic_secret).
;   The body is httpasm_tls13_receive's: this entry's frame is that function's (the same six
;   pushes and 24 octets), so its handshake path and its event tail - the CONNECTED, TICKET and
;   FAILED events - are this call's too, by a jump into them. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_quic_receive:function (httpasm_tls13_quic_receive.end - httpasm_tls13_quic_receive)
align 16
httpasm_tls13_quic_receive:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 24                         ; (httpasm_tls13_receive's frame, to share its tail)
    mov     rbx, rdi
    mov     ebp, esi                        ; the level
    mov     r12, rdx                        ; the data
    mov     r13, rcx                        ; its octets: what the tail answers as consumed
    mov     r14, r8                         ; the event
    xor     eax, eax
    mov     [r14], rax                      ; NONE, until the data says otherwise
    mov     [r14 + 8], rax
    mov     [r14 + 16], rax
    mov     [r14 + 24], rax
    mov     dword [rbx + httpasm_tls13_connection.tickets_pending], 0
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      httpasm_tls13_receive.failed
    mov     rax, [rbx + httpasm_tls13_connection.quic]
    test    rax, rax
    jz      httpasm_tls13_receive.internal ; a record connection: the caller's bug
    test    r13, r13
    jz      httpasm_tls13_receive.consumed  ; nothing given, nothing taken
    movzx   ecx, byte [rax + QS_READ]
    cmp     ebp, ecx
    jne     .level
    mov     [rax + QS_INPUT], cl            ; (ha_tls_handshake's boundary compares with it)
    mov     rsi, r12
    mov     rdx, r13
    jmp     httpasm_tls13_receive.handshake
.level:
    mov     esi, TE_QUIC_VIOLATION          ; data at a level TLS does not read now (4.1.3)
    jmp     httpasm_tls13_receive.fail
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_tls13_output(const httpasm_tls13_connection *c, const uint8_t **out)
;   The octets queued to send: *out and their count (0: none). They stay until _output_done.
;   A leaf: clobbers rax.
; -----------------------------------------------------------------------------
global httpasm_tls13_output:function (httpasm_tls13_output.end - httpasm_tls13_output)
align 16
httpasm_tls13_output:
    mov     rax, [rdi + httpasm_tls13_connection.output]
    add     rax, [rdi + httpasm_tls13_connection.output_start]
    mov     [rsi], rax
    mov     rax, [rdi + httpasm_tls13_connection.output_end]
    sub     rax, [rdi + httpasm_tls13_connection.output_start]
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_tls13_output_done(httpasm_tls13_connection *c, size_t n)
;   Takes n octets (what is queued at most) off the output's front; all of it taken, the span
;   starts over at its front. A leaf: clobbers rax, rsi.
; -----------------------------------------------------------------------------
global httpasm_tls13_output_done:function (httpasm_tls13_output_done.end - httpasm_tls13_output_done)
align 16
httpasm_tls13_output_done:
    mov     rax, [rdi + httpasm_tls13_connection.output_end]
    sub     rax, [rdi + httpasm_tls13_connection.output_start]
    cmp     rsi, rax
    cmova   rsi, rax                        ; no more than is queued
    add     rsi, [rdi + httpasm_tls13_connection.output_start]
    mov     [rdi + httpasm_tls13_connection.output_start], rsi
    cmp     rsi, [rdi + httpasm_tls13_connection.output_end]
    jne     .done
    cmp     qword [rdi + httpasm_tls13_connection.flight], 0
    jne     .done
    xor     eax, eax
    mov     [rdi + httpasm_tls13_connection.output_start], rax
    mov     [rdi + httpasm_tls13_connection.output_end], rax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls13_send(httpasm_tls13_connection *c, const uint8_t *data, size_t length)
;   Seals application data into the output, records of up to a record's content each, as many
;   octets as fit: returns how many it took (0 when the output is full); or -1 before our
;   Finished is out, after our close_notify, or after a failure. A KeyUpdate the peer asked for
;   and the output could not take when the request was read goes first (4.7.3; it goes at once
;   otherwise: ha_tls_message's .key_update); data sealed ends the requests' shared answer
;   (TFB_UPDATE_ANSWERED). Under AES-GCM a KeyUpdate of ours goes before the write key's 2^24.5
;   records run out (5.5), so the key never refuses. (M3 step 9) A TLS 1.2 connection sends only
;   once connected (both Finished messages verified: -1 before, a resumed server's included) and
;   has no KeyUpdate: its records are TLS 1.2's (httpasm_tls12_seal, plaintext of up to the write
;   key's limit), and under AES-GCM the key's last record but one ends the data - a call that can
;   take nothing more for that reason answers -1 (close the connection: its close_notify still
;   fits).
;   ha_tls_send_data's work with no caller buffer. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_send:function (httpasm_tls13_send.end - httpasm_tls13_send)
align 16
httpasm_tls13_send:
    xor     ecx, ecx                        ; the output, not a caller's buffer
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     ha_tls_send_data
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_tls13_send_to(httpasm_tls13_connection *c, const uint8_t *data, size_t length,
;                               uint8_t *out, size_t capacity, size_t *written)
;   httpasm_tls13_send's work (M2 step 6g), the records sealed straight into the caller's
;   out[0..capacity) instead of the output - its socket buffer, say: no copy out of the output,
;   and records as large as the buffer holds (up to a record's content each, as many as fit),
;   where the output's span, sized for the handshake, would cut them small. Only while the
;   output is empty: what it holds (a KeyUpdate, an alert, tickets, a post-handshake answer)
;   goes on the wire first, so with octets queued nothing is sealed and 0 is returned; so too
;   when a KeyUpdate owed (4.7.3) or due (5.5's AES-GCM limit) is queued by the call itself -
;   the caller drains the output, then calls again, and the order on the wire holds. Returns the
;   plaintext octets taken (0 also when not one octet of content fits capacity), *written the
;   records' octets written into out; or -1 as httpasm_tls13_send. written must not be NULL.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_send_to:function (httpasm_tls13_send_to.end - httpasm_tls13_send_to)
align 16
httpasm_tls13_send_to:
    mov     qword [r9], 0                   ; nothing written yet, whatever the answer
    jmp     ha_tls_send_data
.end:

; -----------------------------------------------------------------------------
; ha_tls_place: where httpasm_tls13_send_to puts a record's content, for whoever has that content in several pieces and would copy it together first: put
;   together at that place it is sealed there, and no copy is made of the copy (httpasm_tls13_seal, httpasm_tls12_seal: "in place").
;   In: rdi = a connection that send_to takes data on. Out: eax = the content's distance from the record's start, which is out where nothing was written yet; edx =
;   the most octets of it that one record has. Data at out + eax, of so many octets at the most and with room for all of it, is one record. A
;   longer one would be sealed over: its second record's content lies where the first one's tag goes.
;   Clobbers rcx, rsi.
; -----------------------------------------------------------------------------
global ha_tls_place:function hidden (ha_tls_place.end - ha_tls_place)
align 16
ha_tls_place:
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jnz     .tls12
    mov     eax, HTTPASM_TLS_RECORD_HEADER
    mov     edx, [rdi + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    dec     edx                             ; (the limit counts the type octet behind the content: RFC 8449 4)
    ret
.tls12:
    mov     esi, [rdi + httpasm_tls13_connection.write + httpasm_tls13_record_key.suite]
    call    ha_tls12_suite                  ; ecx = the explicit nonce's octets, which AES-GCM alone has
    lea     eax, [rcx + HTTPASM_TLS_RECORD_HEADER]
    mov     edx, [rdi + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_send_data: application data sealed, the work of httpasm_tls13_send (rcx = 0: into the
;   output) and httpasm_tls13_send_to (rcx = the caller's buffer, r8 = its capacity, r9 = the
;   octets written so far, *r9, which it advances). rdi = the connection, rsi = the data, rdx =
;   its octets -> rax = the octets taken, or -1 (the two functions' headers: what each refuses,
;   what goes first; and, M4 step 3, a QUIC connection, which carries no TLS application data:
;   RFC 9001 4.1.3). In the caller's buffer the records go only while the output is empty, and
;   a KeyUpdate this call queues into the output ends the call there (it must go before them).
;   Frame: seal's 7th argument at SD_ARG (it must sit at [rsp] at the call), the caller's
;   buffer, capacity and written at SD_OUT, SD_CAPACITY, SD_WRITTEN; five pushes + SD_FRAME keep
;   rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
SD_ARG          equ 0
SD_OUT          equ 8
SD_CAPACITY     equ 16
SD_WRITTEN      equ 24
SD_FRAME        equ 32

align 16
ha_tls_send_data:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SD_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     [rsp + SD_OUT], rcx
    mov     [rsp + SD_CAPACITY], r8
    mov     [rsp + SD_WRITTEN], r9
    xor     r14d, r14d                      ; taken
    mov     rax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .done
    ; (M4 step 3) QUIC carries no TLS application data (RFC 9001 4.1.3: "it is an error if they
    ; are received from the TLS stack"): its STREAM frames carry the application's
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .done
    ; (M3 step 9) TLS 1.2 sends once the handshake is complete - both Finished messages verified
    ; (RFC 5246 7.3: "Application data MUST NOT be sent prior to the completion of the first
    ; handshake"). A resumed server's Finished goes before the client's, so ours alone does not
    ; settle it as TLS 1.3's 0.5-RTT data would; and no False Start (RFC 7918) for a client
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jz      .finished
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .done
.finished:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    jnz     .sending
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jz      .done                           ; before our Finished, and no 0-RTT to write (4e)
.sending:
    ; the caller's buffer: only behind an empty output (what it holds goes on the wire first)
    cmp     qword [rsp + SD_OUT], 0
    je      .owed
    mov     rax, [rbx + httpasm_tls13_connection.output_end]
    cmp     rax, [rbx + httpasm_tls13_connection.output_start]
    jne     .taken                          ; (taken 0)
.owed:
    test    dword [rbx + httpasm_tls13_connection.flags], TF_UPDATE_OWED
    jz      .next
    xor     esi, esi                        ; update_not_requested
    call    ha_tls_key_update_send
    test    eax, eax
    jnz     .taken                          ; no room for it: nothing sent (call again)
    cmp     qword [rsp + SD_OUT], 0
    jne     .taken                          ; the caller's buffer: the KeyUpdate goes first
.next:
    cmp     r14, r13
    jae     .taken
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .next12
    cmp     word [rbx + httpasm_tls13_connection.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .room
    cmp     qword [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.sequence], HTTPASM_TLS_GCM_RECORDS - 2
    jb      .room
    ; 0-RTT (4e) under AES-GCM at the key's record limit: no KeyUpdate exists before the
    ; handshake completes (4.7.3 is post-handshake), so the early data ends here - a session whose
    ; allowance passes 2^24.5 records (QUIC-style tickets allow 2^32 - 1 octets) never overruns
    test    dword [rbx + httpasm_tls13_connection.flags], TF_SENT_FINISHED
    jz      .taken
    xor     esi, esi                        ; two records short of the limit: a new key first
    call    ha_tls_key_update_send
    test    eax, eax
    jnz     .taken
    cmp     qword [rsp + SD_OUT], 0
    jne     .taken                          ; the caller's buffer: the KeyUpdate goes first
.room:
    cmp     qword [rsp + SD_OUT], 0
    jne     .room_caller
    xor     edx, edx
    call    ha_tls_out_free                 ; the output's free octets (its reserve kept)
    jmp     .room_known
.room_caller:
    mov     rax, [rsp + SD_CAPACITY]
    mov     rcx, [rsp + SD_WRITTEN]
    sub     rax, [rcx]                      ; the caller's buffer's octets left
.room_known:
    sub     rax, HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG
    jbe     .taken                          ; not even a one-octet record fits
    mov     r15, r13
    sub     r15, r14                        ; what is left
    cmp     r15, rax
    cmova   r15, rax                        ; what fits
    mov     ecx, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    dec     rcx
    cmp     r15, rcx
    cmova   r15, rcx                        ; one record's content at most
    ; early data (4e): no more than the session's allowance (4.7.1: max_early_data_size counts
    ; the content alone); spent, nothing more until the handshake completes
    test    dword [rbx + httpasm_tls13_connection.flags], TF_EARLY_WRITE
    jz      .sized
    mov     ecx, [rbx + httpasm_tls13_connection.early_limit]
    sub     ecx, [rbx + httpasm_tls13_connection.early_count]
    jz      .taken
    cmp     r15, rcx
    cmova   r15, rcx
    add     [rbx + httpasm_tls13_connection.early_count], r15d
.sized:
    lea     rax, [r15 + HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_TAG]
    mov     [rsp + SD_ARG], rax
    lea     rdi, [rbx + httpasm_tls13_connection.write]
    mov     esi, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    lea     rdx, [r12 + r14]
    mov     rcx, r15
    xor     r8d, r8d
    mov     r9, [rsp + SD_OUT]
    test    r9, r9
    jz      .into_output
    mov     rax, [rsp + SD_WRITTEN]
    add     r9, [rax]                       ; past the records written so far
    jmp     .seal
.into_output:
    mov     r9, [rbx + httpasm_tls13_connection.output]
    add     r9, [rbx + httpasm_tls13_connection.output_end]
.seal:
    call    httpasm_tls13_seal
    test    rax, rax
    js      .taken                          ; (unreachable: sizes measured, the limit kept)
.placed:
    cmp     qword [rsp + SD_OUT], 0
    je      .queued
    mov     rcx, [rsp + SD_WRITTEN]
    add     [rcx], rax                      ; the caller's buffer: its count grows
    jmp     .sealed
.queued:
    add     [rbx + httpasm_tls13_connection.output_end], rax
.sealed:
    add     r14, r15
    ; our data went: the next request of the peer's gets an answer of its own (the shared one,
    ; TFB_UPDATE_ANSWERED, covers only the requests read while we sent none)
    btr     dword [rbx + httpasm_tls13_connection.flags], TFB_UPDATE_ANSWERED
    jmp     .next
.next12:
    ; (M3 step 9) TLS 1.2: no KeyUpdate exists (rekeying is a renegotiation, refused), so under
    ; AES-GCM the write key's last record but one ends the data (RFC 9325 4.4's 2^24.5 records
    ; under one key; the last kept for our close_notify): past it nothing more is taken, and a
    ; call that took nothing answers -1 - the connection must be closed. ChaCha20-Poly1305's
    ; sequence numbers outlast any connection.
    cmp     word [rbx + httpasm_tls13_connection.suite], HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256
    je      .room12
    cmp     word [rbx + httpasm_tls13_connection.suite], HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256
    je      .room12
    cmp     qword [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.sequence], HTTPASM_TLS_GCM_RECORDS - 1
    jb      .room12
    test    r14, r14
    jnz     .taken
    mov     rax, -1
    jmp     .done
.room12:
    cmp     qword [rsp + SD_OUT], 0
    jne     .room12_caller
    xor     edx, edx
    call    ha_tls_out_free                 ; the output's free octets (its reserve kept)
    jmp     .room12_known
.room12_caller:
    mov     rax, [rsp + SD_CAPACITY]
    mov     rcx, [rsp + SD_WRITTEN]
    sub     rax, [rcx]                      ; the caller's buffer's octets left
.room12_known:
    sub     rax, HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_EXPLICIT_NONCE + HTTPASM_TLS_TAG
    jbe     .taken                          ; not even a one-octet record fits
    mov     r15, r13
    sub     r15, r14                        ; what is left
    cmp     r15, rax
    cmova   r15, rax                        ; what fits
    mov     ecx, [rbx + httpasm_tls13_connection.write + httpasm_tls13_record_key.limit]
    cmp     r15, rcx
    cmova   r15, rcx                        ; one record's plaintext at most (TLS 1.2's limit
                                            ; counts no type octet: RFC 8449 4)
    lea     rdi, [rbx + httpasm_tls13_connection.write]   ; seal(key, type, content, length, out, capacity)
    mov     esi, HTTPASM_TLS_CONTENT_APPLICATION_DATA
    lea     rdx, [r12 + r14]
    mov     rcx, r15
    lea     r9, [r15 + HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_EXPLICIT_NONCE + HTTPASM_TLS_TAG]
    mov     r8, [rsp + SD_OUT]
    test    r8, r8
    jz      .into_output12
    mov     rax, [rsp + SD_WRITTEN]
    add     r8, [rax]                       ; past the records written so far
    jmp     .seal12
.into_output12:
    mov     r8, [rbx + httpasm_tls13_connection.output]
    add     r8, [rbx + httpasm_tls13_connection.output_end]
.seal12:
    call    httpasm_tls12_seal
    test    rax, rax
    js      .taken                          ; (unreachable: sizes measured, the limit kept)
    jmp     .placed
.taken:
    mov     rax, r14
.done:
    add     rsp, SD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_close(httpasm_tls13_connection *c)
;   Queues close_notify (6.1; AlertLevel warning, as implementations send it): we send nothing
;   more; the peer may go on. Returns 0, or -1 when the connection failed, was closed already, or
;   the record does not fit, or (M4 step 3) on a QUIC connection, which closes by QUIC's
;   CONNECTION_CLOSE and never by an alert (RFC 9001 4.8). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_close:function (httpasm_tls13_close.end - httpasm_tls13_close)
align 16
httpasm_tls13_close:
    push    rbx
    sub     rsp, 16                         ; [rsp]: the alert (one push + 16: aligned)
    mov     rbx, rdi
    mov     eax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .done
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .done
    mov     word [rsp], 0x0001              ; warning (1), close_notify (0)
    mov     esi, HTTPASM_TLS_CONTENT_ALERT
    mov     rdx, rsp
    mov     ecx, 2
    xor     r8d, r8d
    call    ha_tls_out_record
    test    eax, eax
    jnz     .refused
    or      dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    xor     eax, eax
    jmp     .done
.refused:
    mov     eax, -1
.done:
    add     rsp, 16
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_abort(httpasm_tls13_connection *c, uint32_t alert)
;   Fails the connection with an alert of the caller's (2026-12-31): one who judges what the engine does not, a client's certificate above all.
;   As a failure of the engine's own (ha_tls_fail): the alert is queued, fatal, under the write key if there is one; the secrets are forgotten; every
;   later call answers FAILED with this alert. After our close_notify nothing goes any more (6.1), and on a QUIC connection neither (RFC 9001 4.8):
;   its caller closes with CRYPTO_ERROR and the alert. Returns 0, or -1 for a connection that failed already, and for a number that is no error
;   alert: 0 is close_notify (httpasm_tls13_close), and an alert has one octet; nothing changed then. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_abort:function (httpasm_tls13_abort.end - httpasm_tls13_abort)
align 16
httpasm_tls13_abort:
    push    rbx                             ; (aligned for the call)
    mov     rbx, rdi
    mov     eax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .done
    lea     ecx, [rsi - 1]
    cmp     ecx, 255
    jae     .done
    call    ha_tls_fail
    xor     eax, eax
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_tls13_hold_tickets(httpasm_tls13_connection *c)
;   (2026-12-31) A server's connection, right behind its init: its client gets no ticket where it shows a certificate, until
;   httpasm_tls13_give_tickets. The engine makes the tickets as it takes the client's last flight, before anybody could judge that certificate;
;   and whoever comes back with one shows none, so it would let in the next time who is refused this time. A client that shows none gets its
;   tickets as ever, and so does one that comes back with a ticket: that one was given. A leaf: clobbers nothing.
; -----------------------------------------------------------------------------
global httpasm_tls13_hold_tickets:function (httpasm_tls13_hold_tickets.end - httpasm_tls13_hold_tickets)
align 16
httpasm_tls13_hold_tickets:
    or      byte [rdi + httpasm_tls13_connection.tls12], T2_TICKETS_HELD
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_give_tickets(httpasm_tls13_connection *c)
;   Ends httpasm_tls13_hold_tickets: over TLS 1.3 with its handshake done, the tickets that are owed are queued now (ha_tls_tickets_send: as many as
;   the output takes); before that they go when they are due, TLS 1.2's with the handshake's end. A TLS 1.2 client whose handshake is over
;   has its empty one (tls/server12.asm's ha_tls12_ticket_message): it gets none any more, nor does anybody after our close_notify.
;   Returns 0, with nothing held too; or -1 for a connection that failed, by now or here (the random source: internal_error, as at any draw).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_give_tickets:function (httpasm_tls13_give_tickets.end - httpasm_tls13_give_tickets)
align 16
httpasm_tls13_give_tickets:
    push    rbx                             ; (aligned for the calls)
    mov     rbx, rdi
    mov     eax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_FAILED
    je      .done
    xor     eax, eax
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_TICKETS_HELD
    jz      .done
    and     byte [rbx + httpasm_tls13_connection.tls12], ~T2_TICKETS_HELD
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .done
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .done
    call    ha_tls_tickets_send             ; (nothing is owed any more where they went with the handshake)
    test    eax, eax
    jz      .done
    mov     esi, HTTPASM_TLS_ALERT_INTERNAL_ERROR
    call    ha_tls_fail
    mov     eax, -1
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_key_update(httpasm_tls13_connection *c, int request)
;   Queues our KeyUpdate (request nonzero: update_requested, unless our last request is still
;   unanswered: ha_tls_key_update_send) and moves to our next write key. Returns 0, or -1 before
;   the handshake completed, after a failure or our close_notify, when the record does not fit,
;   once 2^48 - 1 updates went (4.7.3's epoch), or on a TLS 1.2 connection (M3 step 9: TLS 1.2
;   has no KeyUpdate - its keys change by renegotiation alone, which the engine refuses), or on a
;   QUIC connection (M4 step 3, RFC 9001 6: "Endpoints MUST NOT send a TLS KeyUpdate message";
;   QUIC's key phase does it: httpasm_quic_key_update).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_key_update:function (httpasm_tls13_key_update.end - httpasm_tls13_key_update)
align 16
httpasm_tls13_key_update:
    push    rbx                             ; (one push: rsp 16-aligned at the call)
    mov     rbx, rdi
    mov     eax, -1
    cmp     dword [rbx + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .done
    cmp     qword [rbx + httpasm_tls13_connection.quic], 0
    jne     .done
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLOSED
    jnz     .done
    test    byte [rbx + httpasm_tls13_connection.tls12], T2_ON
    jnz     .done                           ; (M3 step 9: no KeyUpdate in TLS 1.2)
    xor     eax, eax
    test    esi, esi
    setnz   al
    mov     esi, eax
    call    ha_tls_key_update_send
.done:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_negotiated(const httpasm_tls13_connection *c, uint32_t *suite, uint32_t *group,
;                              uint32_t *scheme)
;   What the handshake chose so far (0 for what is not chosen; any pointer may be NULL; a
;   client's scheme is the server's CertificateVerify's). Returns 0 before a ServerHello (a
;   server's before it sent its ServerHello or HelloRetryRequest; a client's until the server's
;   ServerHello came, a HelloRetryRequest's suite and group already reported), 1 while the
;   handshake goes on, 2 once connected, -1 after a failure. A leaf: clobbers rax.
; -----------------------------------------------------------------------------
global httpasm_tls13_negotiated:function (httpasm_tls13_negotiated.end - httpasm_tls13_negotiated)
align 16
httpasm_tls13_negotiated:
    movzx   eax, word [rdi + httpasm_tls13_connection.suite]
    test    rsi, rsi
    jz      .group
    mov     [rsi], eax
.group:
    movzx   eax, word [rdi + httpasm_tls13_connection.group]
    test    rdx, rdx
    jz      .scheme
    mov     [rdx], eax
.scheme:
    movzx   eax, word [rdi + httpasm_tls13_connection.scheme]
    test    rcx, rcx
    jz      .state
    mov     [rcx], eax
.state:
    mov     eax, [rdi + httpasm_tls13_connection.state]
    cmp     eax, TS_FAILED
    je      .failed
    cmp     eax, TS_CONNECTED
    je      .connected
    test    eax, eax
    jz      .start
    cmp     eax, TC_WAIT_SH
    je      .start                          ; a client before the ServerHello (a retry's included)
    mov     eax, 1
    ret
.connected:
    mov     eax, 2
    ret
.failed:
    mov     eax, -1
    ret
.start:
    xor     eax, eax                        ; TS_START: no answer sent yet
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_version(const httpasm_tls13_connection *c)
;   (M3 step 9) The protocol version the handshake negotiated: 0x0304 (TLS 1.3) or 0x0303 (TLS
;   1.2), once settled - a server's at the ClientHello it answered, a client's at the server's
;   ServerHello (a HelloRetryRequest settles TLS 1.3); 0 before, and after a failure that came
;   first. The httpasm_tls13_* calls serve both versions (one engine); what TLS 1.2 lacks they
;   refuse (KeyUpdate, the exporter, post-handshake authentication: -1). A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls13_version:function (httpasm_tls13_version.end - httpasm_tls13_version)
align 16
httpasm_tls13_version:
    mov     eax, 0x0303
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jnz     .done
    xor     eax, eax
    cmp     word [rdi + httpasm_tls13_connection.suite], 0
    je      .done                           ; nothing negotiated yet (or a failure before it)
    mov     eax, 0x0304                     ; (a TLS 1.3 suite: TLS 1.3's code points alone)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_peer_certificates(const httpasm_tls13_connection *c, const uint8_t **list,
;                                     size_t *length)
;   The client's certificate_list as it sent it (CertificateEntry { cert_data, extensions }, the
;   leaf first: httpasm_tls13_certificate_entry walks it), kept in the connection's peer-chain
;   span: *list and *length (any pointer may be NULL). Returns its entries' count (0: the client
;   declined, an empty Certificate), or -1 before the client's Certificate came (no client
;   authentication configured, or not that far yet). The engine proved the client holds the
;   leaf's key (its CertificateVerify); whether the chain is to be trusted (issuers, names, dates)
;   is the caller's to judge (M3 brings validation). Valid until the connection is wiped. A leaf:
;   clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_tls13_peer_certificates:function (httpasm_tls13_peer_certificates.end - httpasm_tls13_peer_certificates)
align 16
httpasm_tls13_peer_certificates:
    mov     eax, -1
    test    dword [rdi + httpasm_tls13_connection.flags], TF_PEER_CHAIN
    jz      .done
    test    rsi, rsi
    jz      .length
    mov     rcx, [rdi + httpasm_tls13_connection.peer]
    mov     [rsi], rcx
.length:
    test    rdx, rdx
    jz      .count
    mov     rcx, [rdi + httpasm_tls13_connection.peer_length]
    mov     [rdx], rcx
.count:
    mov     eax, [rdi + httpasm_tls13_connection.peer_count]
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_forget_chain: nobody reads the peer's certificates any more: httpasm_tls13_peer_certificates answers -1 again, and what kept the connection from
;   settling is gone (ha_tls_settle). Whether the engine validated them is still told (httpasm_tls13_peer_verified).
;   In: rdi = a server's connection, connected: before that its tickets still need the leaf (tls/ticket.asm). A leaf: clobbers nothing.
; -----------------------------------------------------------------------------
global ha_tls_forget_chain:function hidden (ha_tls_forget_chain.end - ha_tls_forget_chain)
align 16
ha_tls_forget_chain:
    and     dword [rdi + httpasm_tls13_connection.flags], ~TF_PEER_CHAIN
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_resumed(const httpasm_tls13_connection *c, uint8_t leaf[32])
;   Whether the handshake resumed a session (4e) and whose certificate stands behind it: -1
;   before the ServerHello settled it, or after a failure; 0 for a full handshake; 1 resumed with
;   no certificate behind the PSK (a server's ticket from a client that did not authenticate);
;   2 resumed, leaf (NULL allowed) then the SHA-256 of the peer's leaf certificate the session
;   carried - for a client the server's, which its first handshake proved and its caller then
;   judged (judge it again: the chain is not sent again); for a server the client's. A resumed
;   connection has no peer chain (httpasm_tls13_peer_certificates: -1). A leaf: clobbers rax,
;   rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_tls13_resumed:function (httpasm_tls13_resumed.end - httpasm_tls13_resumed)
align 16
httpasm_tls13_resumed:
    mov     eax, -1
    mov     ecx, [rdi + httpasm_tls13_connection.state]
    cmp     ecx, TS_FAILED
    je      .done
    cmp     ecx, TS_START
    je      .done
    cmp     ecx, TS_WAIT_CH2
    je      .done
    cmp     ecx, TC_WAIT_SH
    je      .done                           ; (a ServerHello not taken yet: unsettled)
    xor     eax, eax
    test    dword [rdi + httpasm_tls13_connection.flags], TF_RESUMED
    jz      .done
    mov     eax, 1
    test    dword [rdi + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     .leaf                           ; (a client's session always names its server)
    test    byte [rdi + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CLIENT_AUTH
    jz      .done
.leaf:
    mov     eax, 2
    test    rsi, rsi
    jz      .done
%assign k 0
%rep 4
    mov     rdx, [rdi + httpasm_tls13_connection.resumed_leaf + k]
    mov     [rsi + k], rdx
%assign k k + 8
%endrep
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_exporter(const httpasm_tls13_connection *c, const uint8_t *label,
;                            size_t label_length, const uint8_t *context, size_t context_length,
;                            uint8_t *out, size_t length)
;   (M2 step 6) TLS-Exporter(label, context, length) (RFC 9846 7.5) of a connection: from its own
;   exporter_master_secret (7.5: "Implementations MUST use the exporter_secret unless explicitly
;   specified by the application"), once the handshake completed - so a caller cannot take an
;   early exporter for this one (there is no early exporter: F.5.1) - and through its close; a
;   failed connection forgot the secret (6), and answers -1. httpasm_tls13_export does the work:
;   its rules on the label (1 to 249 octets) and the length (255 Hash.length at most) are this
;   call's. A TLS 1.2 connection (M3 step 9) has no exporter_master_secret - RFC 5705's TLS 1.2
;   exporter is not among the engine's documents - and answers -1. Returns 0, or -1 (nothing
;   written: export checks before it writes). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls13_exporter:function (httpasm_tls13_exporter.end - httpasm_tls13_exporter)
align 16
httpasm_tls13_exporter:
    cmp     dword [rdi + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .refused                        ; (FAILED, or the handshake still going)
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jnz     .refused                        ; (M3 step 9: no TLS 1.2 exporter)
    ; export(hash, exporter_secret, label, label_length, context, context_length, out, length):
    ; six arguments move up one register, out and length go to the stack
    mov     rax, [rsp + 8]                  ; length, our seventh argument
    sub     rsp, 24                         ; two stack arguments (entry 8 + 24: aligned at the call)
    mov     [rsp], r9                       ; out
    mov     [rsp + 8], rax                  ; length
    mov     r10, rdi
    mov     r9, r8                          ; context_length
    mov     r8, rcx                         ; context
    mov     rcx, rdx                        ; label_length
    mov     rdx, rsi                        ; label
    lea     rsi, [r10 + httpasm_tls13_connection.exporter]
    movzx   edi, byte [r10 + httpasm_tls13_connection.hash]
    call    httpasm_tls13_export
    add     rsp, 24
    ret
.refused:
    mov     eax, -1
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_tls13_wipe(httpasm_tls13_connection *c)
;   Zeroes the connection's spans and then the connection itself: its secrets, keys and state
;   (the peer chain too: what a client sent is the connection's to forget with it). The ECH span
;   (4f5) among the spans: its HPKE context holds the key schedule's secrets and its areas the
;   inner hello (the true server name, the PSK's identity) - M2 step 6 found the wipe passing it
;   over. (M4 step 3) The QUIC span too, all QS_SIZE octets: its secrets by level (QUIC keeps
;   none of TLS's once it discards a level, but a caller may wipe before), our transport
;   parameters' place and the peer's parameters - the first test of a wiped QUIC connection
;   found it passed over. A leaf: clobbers rax, rcx, rdi, rsi.
; -----------------------------------------------------------------------------
global httpasm_tls13_wipe:function (httpasm_tls13_wipe.end - httpasm_tls13_wipe)
align 16
httpasm_tls13_wipe:
    mov     rsi, rdi
    call    tls_wipe_spans
    mov     rdi, rsi
    mov     ecx, httpasm_tls13_connection_size
    rep     stosb
    ret
.end:

; tls_wipe_spans: a connection's spans zeroed, the record itself as it was. In: rsi = the connection (kept). Out: eax = 0.
;   A leaf: clobbers rcx, rdi.
align 16
tls_wipe_spans:
    xor     eax, eax
    mov     rdi, [rsi + httpasm_tls13_connection.message]
    test    rdi, rdi
    jz      .peer
    mov     rcx, [rsi + httpasm_tls13_connection.message_capacity]
    rep     stosb
.peer:
    mov     rdi, [rsi + httpasm_tls13_connection.peer]
    test    rdi, rdi
    jz      .ech
    mov     rcx, [rsi + httpasm_tls13_connection.peer_capacity]
    rep     stosb
.ech:
    ; the ECH span's octets as init laid it out: a client's head and three areas, a server's
    ; head and two, each area .ech_capacity octets (the configuration's max_message)
    mov     rdi, [rsi + httpasm_tls13_connection.ech]
    test    rdi, rdi
    jz      .quic
    mov     rcx, [rsi + httpasm_tls13_connection.ech_capacity]
    test    dword [rsi + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .ech_server
    lea     rcx, [rcx + rcx * 2 + ES_CLIENT]
    jmp     .ech_wipe
.ech_server:
    lea     rcx, [rcx * 2 + ES_SERVER]
.ech_wipe:
    rep     stosb
.quic:
    ; (M4 step 3) the QUIC span, its size fixed (tls/engine.inc's QS_SIZE), or a settled connection's: its head
    mov     rdi, [rsi + httpasm_tls13_connection.quic]
    test    rdi, rdi
    jz      .output
    mov     ecx, QS_SIZE
    test    byte [rdi + QS_FLAGS], QF_SETTLED
    jz      .quic_wipe
    mov     ecx, QS_PEER
.quic_wipe:
    rep     stosb
.output:
    mov     rdi, [rsi + httpasm_tls13_connection.output]
    test    rdi, rdi
    jz      .wiped
    mov     rcx, [rsi + httpasm_tls13_connection.output_capacity]
    rep     stosb
.wiped:
    ret

; -----------------------------------------------------------------------------
; ha_tls_settle: a server's connection whose handshake is over moves into a small room, and all the memory that it was started with is its
;   caller's again (2026-12-27, for the HTTPS server: a handshake takes a round trip, and the connection that it makes lives for minutes with 21 KiB
;   that nothing reads any more). Its spans are wiped first: what the peer's hello said, our flight, ECH's keys and inner hello.
;   What may still come needs no more: a KeyUpdate is the only handshake message that a connected TLS 1.3 server takes, and it
;   queues KeyUpdates and alerts alone - application data go through httpasm_tls13_send_to into its caller's own memory (httpasm_tls13_send
;   would find room for records of some hundred octets only). A client's certificate to be asked for later has no
;   place any more: httpasm_tls13_request_certificate answers -1.
;   (2026-12-28) A QUIC connection settles as well: the head of its span - the secrets that no level has forgotten, the levels, the version - moves
;   into the room before the two others, and what QUIC read by then is gone: the peer's transport parameters (httpasm_tls13_quic_params
;   answers -1 again) and the caller's own, which TLS only ever pointed at.
;   Not settled, and nothing changed: a handshake not over; a client's connection (session tickets still come to it); TLS 1.2 (a renegotiation's
;   hello is read before it is refused); one whose client gave a certificate
;   (httpasm_tls13_peer_certificates reads the chain where it is); an answer to a certificate's request, or a message, half there; output
;   waiting, as the tickets do that were made when the client's Finished was read. Ask again when the output has gone.
;   In: rdi = the connection, rsi = the room (8-aligned), which has to outlive it, rdx = its octets. Out: eax = 0, or -1 (as above, or a room of less
;   than TE_SETTLED_MESSAGE + TE_SETTLED_OUTPUT octets, of HA_TLS_SETTLED_QUIC for QUIC). A leaf but for tls_wipe_spans: clobbers rcx, rdx, rsi,
;   rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_tls_settle:function hidden (ha_tls_settle.end - ha_tls_settle)
align 16
ha_tls_settle:
    mov     eax, -1
    cmp     rdx, TE_SETTLED_MESSAGE + TE_SETTLED_OUTPUT
    jb      .done
    cmp     dword [rdi + httpasm_tls13_connection.state], TS_CONNECTED
    jne     .done
    test    dword [rdi + httpasm_tls13_connection.flags], TF_CLIENT | TF_PEER_CHAIN
    jnz     .done
    test    byte [rdi + httpasm_tls13_connection.tls12], T2_ON
    jnz     .done
    cmp     dword [rdi + httpasm_tls13_connection.auth_state], TA_NONE
    jne     .done
    ; (Half a message: a client may cut its KeyUpdate into two records, and send the first one right behind its Finished. The HTTPS server never asks
    ; while output waits, for it takes that as it comes: this look is for a caller that does.)
    mov     rcx, [rdi + httpasm_tls13_connection.message_length]
    or      rcx, [rdi + httpasm_tls13_connection.output_end]    ; (0 once all of it was taken: httpasm_tls13_output_done)
    or      rcx, [rdi + httpasm_tls13_connection.flight]
    jnz     .done
    mov     r8, rsi
    mov     r9, [rdi + httpasm_tls13_connection.quic]
    test    r9, r9
    jz      .spans
    ; QUIC: its span's head first, before the span is wiped.
    cmp     rdx, HA_TLS_SETTLED_QUIC
    jb      .done
    push    rdi
    mov     rdi, rsi
    mov     rsi, r9
    mov     ecx, QS_PEER
    rep     movsb
    pop     rdi
    mov     r9, r8                          ; where it is now
    add     r8, QS_PEER
    sub     rdx, QS_PEER
.spans:
    mov     rsi, rdi
    call    tls_wipe_spans                  ; (rsi kept, eax = 0)
    test    r9, r9
    jz      .moved
    mov     [rsi + httpasm_tls13_connection.quic], r9
    mov     byte [r9 + QS_FLAGS], QF_SETTLED    ; (QF_PEER with it: the parameters are gone)
    mov     [r9 + QS_PEER_LENGTH], rax
    mov     [r9 + QS_PARAMS], rax
    mov     [r9 + QS_PARAMS_LENGTH], rax
.moved:
    mov     [rsi + httpasm_tls13_connection.peer], rax
    mov     [rsi + httpasm_tls13_connection.peer_capacity], rax
    mov     [rsi + httpasm_tls13_connection.ech], rax
    mov     [rsi + httpasm_tls13_connection.ech_capacity], rax
    mov     [rsi + httpasm_tls13_connection.verify], rax
    mov     [rsi + httpasm_tls13_connection.message], r8
    mov     qword [rsi + httpasm_tls13_connection.message_capacity], TE_SETTLED_MESSAGE
    add     r8, TE_SETTLED_MESSAGE
    sub     rdx, TE_SETTLED_MESSAGE
    mov     [rsi + httpasm_tls13_connection.output], r8
    mov     [rsi + httpasm_tls13_connection.output_capacity], rdx
.done:
    ret
.end:
