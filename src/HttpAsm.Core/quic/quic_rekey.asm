; =============================================================================
; quic/quic_rekey.asm - the QUIC connection's key update (M4 step 4d; RFC 9001 6) and the AEAD
; limits (RFC 9001 6.6).
;
; Generations: the 1-RTT keys TLS hands over are generation 0, key phase 0; each update makes the
; next generation from the current one's secret (httpasm_quic_key_update: "quic ku", the header
; protection key kept - RFC 9001 6 never updates it). Each direction keeps its current key
; (KS_APP_RX, KS_APP_TX) with its secret (.secret_rx, .secret_tx) and the next generation, made
; ahead (KS_NEXT_RX, KS_NEXT_TX, .next_secret_*): a packet whose phase bit says "next" opens with
; a key that exists already, so neither the peer's update nor a forged phase bit shows in the time
; a packet takes (6.3-1, 9.5-3). The read side also keeps the generation before (KS_PREVIOUS_RX)
; for three PTOs after the update, for what the peer sent before it (6.1-8, 6.5-7).
;
; Which read key opens a 1-RTT packet (quic_recv.asm, RFC 9001 6.5's method, chosen without a
; branch): its phase bit the current generation's - the current key; else, its number below the
; first opened under the current generation - the previous key while it is kept, and once it is gone
; the next key all the same (one open whatever the bits say, 6.3-1: such a late packet fails to open,
; and one that opens is the peer's next keys on a number below a packet of older ones - 6.4-2#1,
; KEY_UPDATE_ERROR); else the next key. One key is tried per packet: a failed open destroys the
; payload (httpasm_quic_open_ct moves the ciphertext before the tag is checked and zeroes it on a
; failure: M4 step 10e). A packet the next key opens is the peer's update or its
; answer to ours: the read side moves on (ha_quic_ku_read) and, when the peer began it, the write
; side too, before anything else goes (6.2-2).
;
; Our update (httpasm_quic_update_keys, or ha_quic_ku_limit near AES-GCM's confidentiality limit)
; goes only once the handshake is confirmed (6.1-5#1) and - a subsequent one (6.1-5#2 binds those
; alone: the first generation counts as acknowledged from the start) - once a packet of the current
; write generation was acknowledged, three PTOs after that acknowledgment (6.5-6's SHOULD; the
; limit's MUST goes first), and with no previous read generation kept: one update in flight at a
; time, so "the current write generation" is "numbered from .tx_first_pn on" (the 6.2-4 check below).
;
; The checks RFC 9001's MAYs offer, taken: a peer's second update before any ACK of ours named the
; packet that began its first - it cannot have had the acknowledgment 6.1-5#2 requires - is
; KEY_UPDATE_ERROR (6.2-3; its first update follows none, so it is never refused so); so is an ACK in
; a packet the previous generation opened that names a
; packet of our current write generation - the peer had to update before acknowledging it
; (6.2-2#2), so the ACK claims an order of events that cannot be (6.2-4). With a previous read
; generation kept, our write side is always where the read side is (our update waits for the old one
; to go; the peer's moves both), so "of the current write generation" is "numbered from .tx_first_pn
; on" - no record needs to keep the phase it went under. The limits:
; past AES-GCM's 2^23 packets less a margin an update starts; with none possible as the limit nears,
; AEAD_LIMIT_REACHED (6.6-4#3, #5); failed opens across every key past 2^52 (AES-GCM) or 2^36
; (ChaCha20-Poly1305): AEAD_LIMIT_REACHED (6.6-6#2).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern httpasm_quic_key_update
extern ha_quic_pto
extern ha_quic_fail

; AES-GCM's confidentiality limit (RFC 9001 6.6: 2^23 packets under one key), where our update starts
; before it (a 65,536-packet margin: room for its acknowledgment at any rate a connection sends), and
; where, an update still impossible, the connection closes - 64 packets before the limit, enough for
; the CONNECTION_CLOSE and the closing state's answers (10.2.1) under the old key.
KU_GCM_LIMIT        equ HA_QUIC_GCM_LIMIT
KU_START            equ KU_GCM_LIMIT - (1 << 16)
KU_CLOSE            equ KU_GCM_LIMIT - HA_QUIC_CLOSE_RESERVE   ; (quic_send.asm stops all else here)
; The integrity limits (RFC 9001 6.6, Appendix B): failed opens across a connection's keys.
KU_GCM_FORGED       equ 1 << 52
KU_CHACHA_FORGED    equ 1 << 36

section .text

; -----------------------------------------------------------------------------
; ha_quic_ku_install - a 1-RTT key TLS's secret just made (quic_crypto.asm's pump): the secret kept
; for the updates (TLS discards its own with the handshake) and the next generation made from it,
; before any packet can ask for it. The first write generation counts as acknowledged (KU_TX_ACKED):
; 6.1-5#2 asks an acknowledgment before a subsequent update alone, so our first needs nothing past
; the handshake's confirmation (and 6.5-6's wait follows an update, which none preceded).
;   In: rbx the connection, esi 1 for the write direction (KS_APP_TX installed), 0 for the read
;   (KS_APP_RX), rdx the secret (48 octets readable: the suite's hash length, 32 or 48, is used).
;   Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (the update refused the key's suite or version - the
;   pump made the key from them, so never). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ku_install:function hidden (ha_quic_ku_install.end - ha_quic_ku_install)
align 16
ha_quic_ku_install:
    push    r12
    mov     r12d, esi
    lea     rdi, [rbx + ha_quic_conn.secret_rx]
    lea     rax, [rbx + ha_quic_conn.secret_tx]
    test    esi, esi
    jz      .read
    or      byte [rbx + ha_quic_conn.ku_flags], KU_TX_ACKED
    mov     rdi, rax
.read:
    mov     rsi, rdx
    mov     ecx, 48
    rep     movsb
    mov     esi, r12d
    call    ha_quic_ku_next                 ; (rsp 16-aligned: one push after the call)
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_next - one direction's next generation made from its current one: the next key and its
; secret (httpasm_quic_key_update), ready for the update that will promote them.
;   In: rbx the connection, esi 0 the read direction, 1 the write; rsp 16-aligned at the call's
;   push (callers keep the usual alignment). Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (an unknown
;   suite or version in the current key: never - TLS's suites and the connection's versions alone
;   make keys). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_ku_next:
    sub     rsp, 8                          ; (16-aligned at the call)
    test    esi, esi
    jnz     .write
    QKEY    rdi, KS_APP_RX
    lea     rsi, [rbx + ha_quic_conn.secret_rx]
    lea     rdx, [rbx + ha_quic_conn.next_secret_rx]
    QKEY    rcx, KS_NEXT_RX
    jmp     .make
.write:
    QKEY    rdi, KS_APP_TX
    lea     rsi, [rbx + ha_quic_conn.secret_tx]
    lea     rdx, [rbx + ha_quic_conn.next_secret_tx]
    QKEY    rcx, KS_NEXT_TX
.make:
    call    httpasm_quic_key_update
    add     rsp, 8
    test    eax, eax
    jnz     .internal
    ret
.internal:
    mov     eax, -HTTPASM_QUIC_INTERNAL_ERROR
    ret

; -----------------------------------------------------------------------------
; ha_quic_ku_read - a 1-RTT packet opened with the next read generation (quic_recv.asm): the peer's
; update, or its answer to ours. Checked first: a second one the peer began before any ACK of ours
; named the packet that began its first is the consecutive kind (6.2-3: KEY_UPDATE_ERROR - the
; peer's first update follows nothing it could have had to await). Then the read side moves on - the
; current key becomes the previous (kept three PTOs: 6.5-7), the next the current, the phase flips,
; the packet's number is the generation's first - and the generation after is made at once
; (9.5-3); when the peer began it, the write side moves on too, before the packet's frames are
; taken, so nothing - an ACK least of all - goes under the old keys after it (6.2-2).
;   In: rbx the connection (.now set), rdx the packet's number. Out: eax 0 or -error
;   (KEY_UPDATE_ERROR, or INTERNAL_ERROR from a generation's making: never). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ku_read:function hidden (ha_quic_ku_read.end - ha_quic_ku_read)
align 16
ha_quic_ku_read:
    push    r12
    push    r13
    sub     rsp, 8                          ; (16-aligned at the calls)
    mov     r12, rdx                        ; the packet's number
    ; Begun by the peer when our write side is where the read side is (ours, begun, runs ahead).
    movzx   eax, byte [rbx + ha_quic_conn.rx_phase]
    xor     r13d, r13d                      ; 1: the peer began it
    cmp     al, [rbx + ha_quic_conn.tx_phase]
    jne     .move
    mov     r13d, 1
    test    byte [rbx + ha_quic_conn.ku_flags], KU_RX_UPDATED
    jz      .move                           ; its first: nothing before it to await
    mov     rax, [rbx + ha_quic_conn.ack_sent_next]
    cmp     rax, [rbx + ha_quic_conn.rx_first_pn]
    jbe     .consecutive                    ; no ACK of ours named the packet that began the last (6.2-3)
.move:
    ; The current read key becomes the previous one, the next the current (copies between the
    ; slots: .keys_rx keeps pointing at KS_APP_RX).
    QKEY    rsi, KS_APP_RX
    QKEY    rdi, KS_PREVIOUS_RX
    mov     ecx, httpasm_quic_key_size
    rep     movsb
    QKEY    rsi, KS_NEXT_RX
    QKEY    rdi, KS_APP_RX
    mov     ecx, httpasm_quic_key_size
    rep     movsb
    lea     rsi, [rbx + ha_quic_conn.next_secret_rx]
    lea     rdi, [rbx + ha_quic_conn.secret_rx]
    mov     ecx, 48
    rep     movsb
    xor     byte [rbx + ha_quic_conn.rx_phase], 1
    mov     [rbx + ha_quic_conn.rx_first_pn], r12
    or      byte [rbx + ha_quic_conn.ku_flags], KU_PREVIOUS | KU_RX_UPDATED
    call    ha_quic_pto
    lea     rax, [rax + rax * 2]            ; three PTOs (6.5-7)
    add     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.previous_until], rax
    xor     esi, esi
    call    ha_quic_ku_next                 ; the generation after, made now (9.5-3)
    test    eax, eax
    jnz     .out
    test    r13d, r13d
    jz      .out                            ; (eax 0: the answer to ours - the write side moved first)
    call    ha_quic_ku_write                ; the peer's: our write side follows (6.2-2#1, #2)
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.consecutive:
    mov     eax, -HTTPASM_QUIC_KEY_UPDATE_ERROR
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_write - the write side moves on: the next write generation becomes the current one (the
; phase flips, the next packet number is the generation's first, nothing of it acknowledged yet) and
; the generation after is made at once. Our update's start, or our answer to the peer's.
;   In: rbx the connection. Out: eax 0, or -HTTPASM_QUIC_INTERNAL_ERROR (ha_quic_ku_next: never).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ku_write:function hidden (ha_quic_ku_write.end - ha_quic_ku_write)
align 16
ha_quic_ku_write:
    sub     rsp, 8                          ; (16-aligned at the call)
    QKEY    rsi, KS_NEXT_TX
    QKEY    rdi, KS_APP_TX
    mov     ecx, httpasm_quic_key_size
    rep     movsb
    lea     rsi, [rbx + ha_quic_conn.next_secret_tx]
    lea     rdi, [rbx + ha_quic_conn.secret_tx]
    mov     ecx, 48
    rep     movsb
    xor     byte [rbx + ha_quic_conn.tx_phase], 1
    mov     rax, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.tx_first_pn], rax
    and     byte [rbx + ha_quic_conn.ku_flags], ~KU_TX_ACKED
    mov     esi, 1
    call    ha_quic_ku_next
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_quic_update_keys(httpasm_quic_connection *c, uint64_t now)
;   Our key update (httpasm.h; RFC 9001 6.1): the write side moves on now; the read side follows when
;   the peer's answer comes. Returns 0, or -1: not connected, the handshake not confirmed (6.1-5#1),
;   no packet of the current write generation acknowledged yet (6.1-5#2), within three PTOs of the
;   acknowledgment that confirmed the last update (6.5-6), or the previous read generation still
;   kept (one update in flight) - and for a connection closing or closed.
; -----------------------------------------------------------------------------
global httpasm_quic_update_keys:function (httpasm_quic_update_keys.end - httpasm_quic_update_keys)
align 16
httpasm_quic_update_keys:
    push    rbx
    mov     rbx, rdi
    cmp     dword [rbx + ha_quic_conn.state], QC_CONNECTED
    jne     .refused
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .refused
    movzx   eax, byte [rbx + ha_quic_conn.ku_flags]
    and     eax, KU_TX_ACKED | KU_PREVIOUS
    cmp     eax, KU_TX_ACKED
    jne     .refused                        ; unacknowledged, or one update in flight still
    cmp     rsi, [rbx + ha_quic_conn.update_at]
    jb      .refused
    mov     [rbx + ha_quic_conn.now], rsi
    call    ha_quic_ku_write                ; (rsp 16-aligned: one push after the call)
    test    eax, eax
    jnz     .refused                        ; (never: see ha_quic_ku_next)
    pop     rbx
    ret
.refused:
    mov     eax, -1
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_acked - a 1-RTT packet of ours newly acknowledged (quic_ack.asm): the first of the current
; write generation lets our next update go, three PTOs on (6.1-5#2, 6.5-6); and an ACK the previous
; read generation opened may not name one of the current write generation (6.2-4: KEY_UPDATE_ERROR).
; While a previous read generation is kept the write side is where the read side is (the file's
; header), so such a packet went under keys newer than those of the ACK naming it - and packets of
; earlier write generations may be acknowledged under any keys.
;   In: rbx the connection (.now, .rx_key set), rdx the packet's number. Out: eax 0 or
;   -HTTPASM_QUIC_KEY_UPDATE_ERROR. Clobbers rax, rcx (rdx kept, and r8: the caller's record).
; -----------------------------------------------------------------------------
global ha_quic_ku_acked:function hidden (ha_quic_ku_acked.end - ha_quic_ku_acked)
align 16
ha_quic_ku_acked:
    cmp     rdx, [rbx + ha_quic_conn.tx_first_pn]
    jb      .done                           ; a packet of an earlier write generation
    cmp     byte [rbx + ha_quic_conn.rx_key], RK_PREVIOUS
    je      .newer                          ; acknowledged under keys older than it went with
    test    byte [rbx + ha_quic_conn.ku_flags], KU_TX_ACKED
    jnz     .done
    or      byte [rbx + ha_quic_conn.ku_flags], KU_TX_ACKED
    push    rdx
    call    ha_quic_pto                     ; (clobbers rcx alone)
    pop     rdx
    lea     rax, [rax + rax * 2]            ; three PTOs (6.5-6)
    add     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.update_at], rax
.done:
    xor     eax, eax
    ret
.newer:
    mov     eax, -HTTPASM_QUIC_KEY_UPDATE_ERROR
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_expire - the previous read generation wiped once its three PTOs ran (6.5-7#2: its key
; discarded; its secret was never kept).
;   In: rbx the connection (.now set). Clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
global ha_quic_ku_expire:function hidden (ha_quic_ku_expire.end - ha_quic_ku_expire)
align 16
ha_quic_ku_expire:
    ; (With no previous generation kept, what follows would change nothing - a slot wiped already, the
    ; flag clear already - so this test saves the work alone: mutation testing's equivalent mutant.)
    test    byte [rbx + ha_quic_conn.ku_flags], KU_PREVIOUS
    jz      .done
    mov     rax, [rbx + ha_quic_conn.now]
    cmp     rax, [rbx + ha_quic_conn.previous_until]
    jb      .done
    call    ha_quic_ku_drop_previous
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_drop_previous - KS_PREVIOUS_RX wiped (zeros: its key is secret) and forgotten.
;   In: rbx the connection. Clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
align 16
ha_quic_ku_drop_previous:
    QKEY    rdi, KS_PREVIOUS_RX
    xor     eax, eax
    mov     ecx, httpasm_quic_key_size
    rep     stosb
    and     byte [rbx + ha_quic_conn.ku_flags], ~KU_PREVIOUS
    ret

; -----------------------------------------------------------------------------
; ha_quic_ku_deadline - the key update's timer for httpasm_quic_deadline: the previous read
; generation's end while it is kept.
;   In: rdi the connection, rax the earliest time so far. Out: rax the earlier of the two. Clobbers
;   rcx.
; -----------------------------------------------------------------------------
global ha_quic_ku_deadline:function hidden (ha_quic_ku_deadline.end - ha_quic_ku_deadline)
align 16
ha_quic_ku_deadline:
    test    byte [rdi + ha_quic_conn.ku_flags], KU_PREVIOUS
    jz      .done
    mov     rcx, [rdi + ha_quic_conn.previous_until]
    cmp     rcx, rax
    cmovb   rax, rcx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_limit - AES-GCM's confidentiality limit, before httpasm_quic_send seals anything (RFC
; 9001 6.6-4): past KU_START packets under the current write key our update starts - the MUST of
; 6.6-4#3 before 6.5-6's SHOULD wait, and a previous read generation still kept dropped early (6.1-8#1
; is kept: a packet of the current generation opened before it became the previous) - when it may:
; the handshake confirmed, the current generation's packets acknowledged. With none possible by
; KU_CLOSE, the connection closes with AEAD_LIMIT_REACHED (6.6-4#5), the packets left carrying the
; close. ChaCha20-Poly1305's limit (2^62) is out of any connection's reach. A connection the update
; cannot be made for (ha_quic_ku_next refusing: never) closes with INTERNAL_ERROR instead.
;   In: rbx the connection (.now set; 1-RTT keys or not). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ku_limit:function hidden (ha_quic_ku_limit.end - ha_quic_ku_limit)
align 16
ha_quic_ku_limit:
    sub     rsp, 8                          ; (16-aligned at the calls)
    cmp     dword [rbx + ha_quic_conn.state], QC_CONNECTED
    jne     .out
    mov     rcx, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8]
    test    rcx, rcx
    jz      .out
    cmp     dword [rcx + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    je      .out
    cmp     qword [rcx + httpasm_quic_key.sealed], KU_START
    jb      .out
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .stuck
    test    byte [rbx + ha_quic_conn.ku_flags], KU_TX_ACKED
    jz      .stuck
    test    byte [rbx + ha_quic_conn.ku_flags], KU_PREVIOUS
    jz      .update
    call    ha_quic_ku_drop_previous
.update:
    call    ha_quic_ku_write
    test    eax, eax
    jz      .out
    mov     esi, HTTPASM_QUIC_INTERNAL_ERROR
    jmp     .fail
.stuck:
    ; No update possible yet: wait for it while the margin lasts, then close.
    mov     rcx, [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_APPLICATION * 8]
    cmp     qword [rcx + httpasm_quic_key.sealed], KU_CLOSE
    jb      .out
    mov     esi, HTTPASM_QUIC_AEAD_LIMIT_REACHED
.fail:
    xor     edx, edx
    call    ha_quic_fail
.out:
    add     rsp, 8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ku_forged - a packet that failed to open (quic_recv.asm), counted across every key of the
; connection: past the integrity limit of the key's AEAD - 2^52 under the AES suites, 2^36 under
; ChaCha20-Poly1305 - the connection closes with AEAD_LIMIT_REACHED (RFC 9001 6.6-6#2).
;   In: rbx the connection, rdi the key that failed. Out: eax 0, or -HTTPASM_QUIC_AEAD_LIMIT_REACHED.
;   Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_ku_forged:function hidden (ha_quic_ku_forged.end - ha_quic_ku_forged)
align 16
ha_quic_ku_forged:
    inc     qword [rbx + ha_quic_conn.forged_total]
    mov     rcx, KU_GCM_FORGED
    mov     rax, KU_CHACHA_FORGED
    cmp     dword [rdi + httpasm_quic_key.suite], HTTPASM_TLS_CHACHA20_POLY1305_SHA256
    cmove   rcx, rax
    xor     eax, eax
    cmp     [rbx + ha_quic_conn.forged_total], rcx
    jbe     .done                           ; (the limit itself allowed: only past it, 6.6-6#2)
    mov     eax, -HTTPASM_QUIC_AEAD_LIMIT_REACHED
.done:
    ret
.end:
