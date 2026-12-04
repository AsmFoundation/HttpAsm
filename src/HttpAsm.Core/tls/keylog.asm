; =============================================================================
; tls/keylog.asm - the key log (RFC 9850, the SSLKEYLOGFILE format; M2 step 4f): each secret of
; RFC 9846's key schedule handed to the configuration's keylog callback as it is made, with its
; label and the connection's client random, so a diagnostic tool (Wireshark) can read a capture.
;
; RFC 9850 1.1: "this mechanism MUST NOT be used in a production system", and conditional
; compilation is "the best way to ensure that deployed binaries cannot be configured to enable
; key logging". Both are honored: the hook is a callback the embedding program must install in
; code (no environment variable or file is read here: nothing an operator of a deployed binary can
; switch on), and a build assembled with HTTPASM_NO_KEYLOG (the MSBuild property
; HttpAsmNoKeyLog=true) has no hook at all - its configuration inits refuse a keylog callback (-1),
; so such a binary cannot log a key whatever its caller does.
;
; The labels (RFC 9850 2.1), and where the engines make each secret:
;   CLIENT_EARLY_TRAFFIC_SECRET      the client's at 0-RTT's offer; the server's only when it
;                                    accepts 0-RTT ("a server that rejects early data will not
;                                    log this secret")
;   CLIENT_HANDSHAKE_TRAFFIC_SECRET  both, at the ServerHello
;   SERVER_HANDSHAKE_TRAFFIC_SECRET  both, at the ServerHello
;   CLIENT_TRAFFIC_SECRET_0          both, at the server's Finished
;   SERVER_TRAFFIC_SECRET_0          both, at the server's Finished
;   EXPORTER_SECRET                  both, at the server's Finished
;   CLIENT_RANDOM                    (M3 step 9) TLS 1.2's master secret, 48 octets whatever the
;                                    suite's hash: a server's at the ClientKeyExchange, a client's
;                                    as it sends it (9850 2.1's TLS 1.2 label)
; EARLY_EXPORTER_SECRET is never logged: the engine makes no early exporter secret. A KeyUpdate's
; secrets have no label (RFC 9850 names generation 0 alone). With ECH (4f, later) the random is the
; inner hello's when ECH was accepted (9850 2.1), and ECH_SECRET and ECH_CONFIG use the outer's.
;
; Constant time: the secret goes to the caller's code, which is the point (the ConstantTime
; build's check installs no key log). The callback runs on the connection's thread, inside the
; engine's call, before the secret's first use; it must not call back into the connection.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

section .rodata
; the labels, NUL-terminated (the callback takes a C string), by KL_* index (tls/engine.inc): each
; found through its offset from kl_base (32-bit differences within the section, which the
; assembler resolves: absolute addresses would need relocations a shared library's read-only
; data may not carry)
kl_base:
kl_early:       db "CLIENT_EARLY_TRAFFIC_SECRET", 0
kl_client_hs:   db "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 0
kl_server_hs:   db "SERVER_HANDSHAKE_TRAFFIC_SECRET", 0
kl_client_ap:   db "CLIENT_TRAFFIC_SECRET_0", 0
kl_server_ap:   db "SERVER_TRAFFIC_SECRET_0", 0
kl_exporter:    db "EXPORTER_SECRET", 0
kl_random:      db "CLIENT_RANDOM", 0
align 4
kl_labels:      dd kl_early - kl_base, kl_client_hs - kl_base, kl_server_hs - kl_base
                dd kl_client_ap - kl_base, kl_server_ap - kl_base, kl_exporter - kl_base
                dd kl_random - kl_base
KL_LABELS       equ ($ - kl_labels) / 4
    times -(KL_LABELS != KL_COUNT) db 0              ; (one label per KL_* index)

section .text

; -----------------------------------------------------------------------------
; ha_tls_keylog: rbx = a connection, esi = a KL_* label, rdx = the secret (.hash_length octets;
;   KL_CLIENT_RANDOM's 48, TLS 1.2's master secret: M3 step 9):
;   the configuration's keylog(context, label, client_random, secret, length) called when there
;   is one (a build with HTTPASM_NO_KEYLOG has none: its inits refuse it, and this returns at
;   once). The client random is .client_random (the client's own; a server's copy of the
;   ClientHello's). Clobbers the caller-saved registers; rbx kept. Called with rsp 8 below a
;   16-octet boundary (a normal call): the callback is called aligned.
; -----------------------------------------------------------------------------
global ha_tls_keylog:function hidden (ha_tls_keylog.end - ha_tls_keylog)
align 16
ha_tls_keylog:
%ifdef HTTPASM_NO_KEYLOG
    ret
%else
    mov     rax, [rbx + httpasm_tls13_connection.config]
    mov     r10, [rax + httpasm_tls13_server_config.keylog]   ; (either role's: the same offset)
    test    r10, r10
    jz      .done
    sub     rsp, 8
    mov     rdi, [rax + httpasm_tls13_server_config.keylog_context]
    lea     rcx, [rel kl_labels]
    mov     esi, esi
    mov     rax, rdx                        ; (the secret, the fourth argument)
    movzx   r8d, byte [rbx + httpasm_tls13_connection.hash_length]
    mov     r9d, HTTPASM_TLS12_MASTER
    cmp     esi, KL_CLIENT_RANDOM
    cmove   r8d, r9d                        ; (M3 step 9) TLS 1.2's master secret: 48 octets
    mov     esi, [rcx + rsi * 4]            ; the label's offset
    lea     rcx, [rel kl_base]
    add     rsi, rcx                        ; its string
    lea     rdx, [rbx + httpasm_tls13_connection.client_random]
    mov     rcx, rax
    call    r10
    add     rsp, 8
.done:
    ret
%endif
.end:
