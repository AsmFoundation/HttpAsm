; =============================================================================
; quic/quic_params.asm - QUIC's transport parameters (M4 step 4a): the quic_transport_parameters
; extension's contents (RFC 9000 18) read into httpasm_quic_params and written from it, with
; RFC 9368 3's version_information, RFC 9221 3's max_datagram_frame_size and RFC 9287 3's
; grease_quic_bit. The TLS QUIC mode carries the octets (httpasm_tls13_quic_*_init's params,
; httpasm_tls13_quic_params); the transport reads the peer's here and writes its own here.
;
; The reader judges each parameter alone, as RFC 9000 7.4 and 18 judge it, and answers
; -TRANSPORT_PARAMETER_ERROR for:
; - a parameter cut short (its identifier, its length, or a value past the input's end);
; - a known parameter twice (RFC9000-7.4-7#2's SHOULD, taken: a repeat leaves no value to trust);
; - a server-only parameter - original_destination_connection_id, stateless_reset_token,
;   preferred_address, retry_source_connection_id - from a client (RFC9000-18.2-8#2);
; - an invalid value (RFC9000-7.4-6): an integer parameter whose value is not exactly one
;   variable-length integer; max_udp_payload_size under 1200; ack_delay_exponent over 20;
;   max_ack_delay at 2^14 or more; initial_max_streams_* over 2^60 (RFC 9000 4.6's "MUST be
;   closed immediately with ... TRANSPORT_PARAMETER_ERROR"); active_connection_id_limit under 2
;   (18.2-6.2.1#2); a connection ID over 20 octets; a stateless reset token not 16 octets;
;   disable_active_migration or grease_quic_bit with a value (RFC 9287 3: "MUST treat receipt of a
;   non-empty value ... as a connection error of type TRANSPORT_PARAMETER_ERROR"); a
;   preferred_address of another length or with a connection ID not 1 to 20 octets
;   (18.2-4.38.1#3);
; - a version_information that does not parse (RFC9368-4-3#2-#5: shorter than four octets, not a
;   multiple of four, a Chosen or an Available Version of zero, and - read by a server - a Chosen
;   Version missing from the Available Versions). The connection's own checks (the chosen version
;   against the one in use, the client's downgrade checks) answer VERSION_NEGOTIATION_ERROR there.
; Parameters the library does not know are skipped (RFC9000-7.4.2-1), the reserved ones
; (31 * N + 27, 18.1) among them. What the parameters must say about the connection - the
; connection IDs' match (7.3), the 0-RTT limits (7.4.1) - is the transport's.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern ha_quic_varint_take
extern ha_quic_varint_put

section .rodata
align 4
; The reader's dispatch for identifiers 0x00-0x11: offsets from the table.
qp_dispatch:
    dd  httpasm_quic_params_read.cid - qp_dispatch          ; 0x00 original_destination_connection_id
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x01 max_idle_timeout
    dd  httpasm_quic_params_read.token - qp_dispatch        ; 0x02 stateless_reset_token
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x03 max_udp_payload_size
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x04 initial_max_data
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x05
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x06
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x07
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x08 initial_max_streams_bidi
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x09 initial_max_streams_uni
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x0a ack_delay_exponent
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x0b max_ack_delay
    dd  httpasm_quic_params_read.empty - qp_dispatch        ; 0x0c disable_active_migration
    dd  httpasm_quic_params_read.preferred - qp_dispatch    ; 0x0d preferred_address
    dd  httpasm_quic_params_read.integer - qp_dispatch      ; 0x0e active_connection_id_limit
    dd  httpasm_quic_params_read.cid - qp_dispatch          ; 0x0f initial_source_connection_id
    dd  httpasm_quic_params_read.cid - qp_dispatch          ; 0x10 retry_source_connection_id
    dd  httpasm_quic_params_read.versions - qp_dispatch     ; 0x11 version_information

; Each integer parameter's field, by identifier (0x00-0x11; 0xff: not an integer).
qp_integer_field:
    db  0xff
    db  httpasm_quic_params.max_idle_timeout
    db  0xff
    db  httpasm_quic_params.max_udp_payload_size
    db  httpasm_quic_params.initial_max_data
    db  httpasm_quic_params.initial_max_stream_data_bidi_local
    db  httpasm_quic_params.initial_max_stream_data_bidi_remote
    db  httpasm_quic_params.initial_max_stream_data_uni
    db  httpasm_quic_params.initial_max_streams_bidi
    db  httpasm_quic_params.initial_max_streams_uni
    db  httpasm_quic_params.ack_delay_exponent
    db  httpasm_quic_params.max_ack_delay
    db  0xff, 0xff
    db  httpasm_quic_params.active_connection_id_limit
    db  0xff, 0xff, 0xff

section .text

; -----------------------------------------------------------------------------
; int httpasm_quic_params_read(const uint8_t *in, size_t length, int from_server,
;                              httpasm_quic_params *params)
;   Reads the transport parameters in[0..length) - a quic_transport_parameters extension's
;   contents - sent by a server (from_server non-zero: a client reading them) or by a client (0:
;   a server reading them) into *params: every field zeroed, then the defaults of the parameters
;   that have one (max_udp_payload_size 65527, ack_delay_exponent 3, max_ack_delay 25,
;   active_connection_id_limit 2), then each parameter that came, its .present bit set
;   (httpasm_abi.inc's HTTPASM_QUIC_TP_*). version_information's Available Versions stay in `in`
;   (.available_versions points there: keep in while params is used). Returns 0, or
;   -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR for what the file's header lists (*params then holds
;   what was read before it). Callee-saved registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_params_read:function (httpasm_quic_params_read.end - httpasm_quic_params_read)
align 16
httpasm_quic_params_read:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rcx                        ; params
    mov     r12d, edx                       ; from_server
    lea     r15, [rdi + rsi]                ; the input's end
    mov     r14, rdi                        ; the cursor
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, httpasm_quic_params_size
    rep     stosb
    mov     qword [rbx + httpasm_quic_params.max_udp_payload_size], HTTPASM_QUIC_TP_DEFAULT_MAX_UDP
    mov     qword [rbx + httpasm_quic_params.ack_delay_exponent], HTTPASM_QUIC_TP_DEFAULT_ACK_EXPONENT
    mov     qword [rbx + httpasm_quic_params.max_ack_delay], HTTPASM_QUIC_TP_DEFAULT_ACK_DELAY
    mov     qword [rbx + httpasm_quic_params.active_connection_id_limit], HTTPASM_QUIC_TP_DEFAULT_CID_LIMIT
.next:
    cmp     r14, r15
    jae     .ok
    mov     r13, r15
    call    ha_quic_varint_take             ; Transport Parameter ID
    jc      .error
    mov     rsi, rax
    call    ha_quic_varint_take             ; Transport Parameter Length
    jc      .error
    mov     rcx, r15
    sub     rcx, r14
    cmp     rax, rcx
    ja      .error                          ; the value runs past the input
    mov     rdx, rax                        ; the value's length
    lea     r13, [r14 + rax]                ; the value's end: its own reads stop there
    ; The known parameters: their present bit (n for 0x00-0x11 and 0x20, 33 for 0x2ab2), a
    ; repeat refused (RFC9000-7.4-7#2); anything else skipped whole (7.4.2-1).
    mov     ecx, esi
    cmp     rsi, HTTPASM_QUIC_TP_VERSION_INFORMATION
    jbe     .bit
    cmp     rsi, HTTPASM_QUIC_TP_MAX_DATAGRAM
    je      .bit
    mov     ecx, HTTPASM_QUIC_TP_GREASE_BIT
    cmp     rsi, HTTPASM_QUIC_TP_GREASE_QUIC_BIT
    je      .bit
    mov     r14, r13                        ; unknown: skipped
    jmp     .next
.bit:
    mov     rax, [rbx + httpasm_quic_params.present]
    bts     rax, rcx
    jc      .error                          ; twice
    mov     [rbx + httpasm_quic_params.present], rax
    test    r12d, r12d
    jnz     .allowed                        ; a server may send any of them
    cmp     ecx, 31
    ja      .allowed
    mov     eax, HTTPASM_QUIC_TP_SERVER_ONLY
    bt      eax, ecx
    jc      .error                          ; a server-only parameter from a client (18.2-8#2)
.allowed:
    cmp     rsi, HTTPASM_QUIC_TP_MAX_DATAGRAM
    je      .datagram
    cmp     rsi, HTTPASM_QUIC_TP_GREASE_QUIC_BIT
    je      .empty
    lea     rax, [rel qp_dispatch]
    movsxd  rcx, dword [rax + rsi * 4]
    add     rcx, rax
    jmp     rcx

.integer:
    ; An integer parameter: exactly one variable-length integer, within its bounds (18.2).
    call    ha_quic_varint_take
    jc      .error
    cmp     r14, r13
    jne     .error                          ; octets left after it, or none at all
    cmp     esi, HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD
    jne     .not_udp
    cmp     rax, HTTPASM_QUIC_TP_MIN_UDP
    jb      .error                          ; "Values below 1200 are invalid."
.not_udp:
    cmp     esi, HTTPASM_QUIC_TP_STREAMS_BIDI
    je      .streams
    cmp     esi, HTTPASM_QUIC_TP_STREAMS_UNI
    jne     .not_streams
.streams:
    mov     rcx, HTTPASM_QUIC_STREAMS_MAX
    cmp     rax, rcx
    ja      .error                          ; past 2^60 (RFC 9000 4.6)
.not_streams:
    cmp     esi, HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT
    jne     .not_exponent
    cmp     rax, HTTPASM_QUIC_TP_MAX_ACK_EXPONENT
    ja      .error                          ; "Values above 20 are invalid."
.not_exponent:
    cmp     esi, HTTPASM_QUIC_TP_MAX_ACK_DELAY
    jne     .not_delay
    cmp     rax, HTTPASM_QUIC_TP_ACK_DELAY_LIMIT
    jae     .error                          ; "Values of 2^14 or greater are invalid."
.not_delay:
    cmp     esi, HTTPASM_QUIC_TP_CID_LIMIT
    jne     .store
    cmp     rax, HTTPASM_QUIC_TP_DEFAULT_CID_LIMIT
    jb      .error                          ; under 2 (18.2-6.2.1#2)
.store:
    lea     rcx, [rel qp_integer_field]
    movzx   ecx, byte [rcx + rsi]
    mov     [rbx + rcx], rax
    jmp     .next

.datagram:
    ; max_datagram_frame_size (RFC 9221 3): an integer, any value.
    call    ha_quic_varint_take
    jc      .error
    cmp     r14, r13
    jne     .error
    mov     [rbx + httpasm_quic_params.max_datagram_frame_size], rax
    jmp     .next

.empty:
    ; disable_active_migration, grease_quic_bit: no value at all.
    test    rdx, rdx
    jnz     .error
    jmp     .next

.cid:
    ; original_destination_connection_id, initial_source_connection_id,
    ; retry_source_connection_id: 0 to 20 octets.
    cmp     rdx, HTTPASM_QUIC_CID_MAX
    ja      .error
    lea     rdi, [rbx + httpasm_quic_params.original_dcid]
    lea     rax, [rbx + httpasm_quic_params.original_dcid_length]
    cmp     esi, HTTPASM_QUIC_TP_INITIAL_SCID
    jne     .cid_retry
    lea     rdi, [rbx + httpasm_quic_params.initial_scid]
    lea     rax, [rbx + httpasm_quic_params.initial_scid_length]
.cid_retry:
    cmp     esi, HTTPASM_QUIC_TP_RETRY_SCID
    jne     .cid_copy
    lea     rdi, [rbx + httpasm_quic_params.retry_scid]
    lea     rax, [rbx + httpasm_quic_params.retry_scid_length]
.cid_copy:
    mov     [rax], dl
    mov     rsi, r14
    mov     rcx, rdx
    rep     movsb
    mov     r14, r13
    jmp     .next

.token:
    ; stateless_reset_token: 16 octets.
    cmp     rdx, 16
    jne     .error
    movdqu  xmm0, [r14]
    movdqu  [rbx + httpasm_quic_params.stateless_reset_token], xmm0
    mov     r14, r13
    jmp     .next

.preferred:
    ; preferred_address (18.2, Figure 22): IPv4 address and port, IPv6 address and port, a
    ; connection ID's length and the ID (1 to 20 octets: 18.2-4.38.1#2-#3), its 16-octet token -
    ; 41 octets beside the ID, which must fill the value exactly.
    cmp     rdx, 41 + 1
    jb      .error
    movzx   eax, byte [r14 + 24]            ; the Connection ID Length
    lea     ecx, [rax - 1]
    cmp     ecx, HTTPASM_QUIC_CID_MAX - 1
    ja      .error                          ; 0, or over 20
    lea     rcx, [rax + 41]
    cmp     rcx, rdx
    jne     .error                          ; not exactly the value
    mov     ecx, [r14]
    mov     [rbx + httpasm_quic_params.preferred_ipv4], ecx
    movzx   ecx, word [r14 + 4]
    rol     cx, 8
    mov     [rbx + httpasm_quic_params.preferred_ipv4_port], cx
    movdqu  xmm0, [r14 + 6]
    movdqu  [rbx + httpasm_quic_params.preferred_ipv6], xmm0
    movzx   ecx, word [r14 + 22]
    rol     cx, 8
    mov     [rbx + httpasm_quic_params.preferred_ipv6_port], cx
    mov     [rbx + httpasm_quic_params.preferred_cid_length], al
    lea     rsi, [r14 + 25]
    lea     rdi, [rbx + httpasm_quic_params.preferred_cid]
    mov     ecx, eax
    rep     movsb                           ; rsi now at the token
    movdqu  xmm0, [rsi]
    movdqu  [rbx + httpasm_quic_params.preferred_token], xmm0
    mov     r14, r13
    jmp     .next

.versions:
    ; version_information (RFC 9368 3): Chosen Version, then Available Versions, four octets
    ; each; no zero among them; read by a server, the chosen one among the available
    ; (RFC9368-4-3#2-#5).
    cmp     rdx, 4
    jb      .error
    test    dl, 3
    jnz     .error
    mov     eax, [r14]
    bswap   eax
    test    eax, eax
    jz      .error
    mov     [rbx + httpasm_quic_params.chosen_version], eax
    lea     rsi, [r14 + 4]
    mov     [rbx + httpasm_quic_params.available_versions], rsi
    lea     rcx, [rdx - 4]
    shr     rcx, 2
    mov     [rbx + httpasm_quic_params.available_count], ecx
    mov     edx, [r14]                      ; the chosen one, as sent (network order)
    xor     edi, edi                        ; found among the available
.version:
    test    rcx, rcx
    jz      .versions_done
    mov     eax, [rsi]
    test    eax, eax
    jz      .error                          ; an Available Version of zero
    cmp     eax, edx
    sete    al
    or      dil, al
    add     rsi, 4
    dec     rcx
    jmp     .version
.versions_done:
    test    r12d, r12d
    jnz     .versions_ok                    ; a server's list need not hold its chosen one
    test    dil, dil
    jz      .error                          ; a client's chosen version not among its own
.versions_ok:
    mov     r14, r13
    jmp     .next

.ok:
    xor     eax, eax
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.error:
    mov     eax, -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR
    jmp     .done
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_quic_params_write(const httpasm_quic_params *params, int server, uint8_t *out,
;                                   size_t capacity)
;   Writes the parameters whose .present bit is set, by identifier, to out[0..capacity): each its
;   identifier, its length and its value (integers in their shortest encodings; the connection IDs,
;   the token and the preferred address from their fields; version_information the chosen version,
;   then available_count versions from .available_versions, network order), then a reserved
;   parameter when .reserved_id is set. `server` says who sends them. Returns the octets written;
;   -1 (out's contents unspecified) when they do not fit, or for anything the reader would refuse
;   from this sender - a server-only parameter from a client, a value out of its bounds, a
;   connection ID over 20 octets (a preferred one not 1 to 20), a chosen version of zero or a
;   zero among the available ones, a client's chosen version missing from its available ones
;   (RFC9368-3-7.2.1#1) - a present bit the library does not know, or a .reserved_id not of the
;   form 31 * N + 27. Callee-saved registers kept.
; -----------------------------------------------------------------------------
global httpasm_quic_params_write:function (httpasm_quic_params_write.end - httpasm_quic_params_write)
align 16
httpasm_quic_params_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi                        ; params
    mov     r12d, esi                       ; server
    mov     r14, rdx                        ; out
    lea     r13, [rdx + rcx]                ; out's end
    mov     rdi, rdx                        ; the cursor
    mov     r15, [rbx + httpasm_quic_params.present]
    ; Known bits only: 0x00-0x11, 0x20, 33.
    mov     rax, r15
    mov     rcx, ~((1 << (HTTPASM_QUIC_TP_VERSION_INFORMATION + 1)) - 1)
    and     rax, rcx
    btr     rax, HTTPASM_QUIC_TP_MAX_DATAGRAM
    btr     rax, HTTPASM_QUIC_TP_GREASE_BIT
    test    rax, rax
    jnz     .refused
    test    r12d, r12d
    jnz     .reserved_check
    test    r15d, HTTPASM_QUIC_TP_SERVER_ONLY
    jnz     .refused                        ; a client never sends them (18.2-8#1)
.reserved_check:
    mov     rax, [rbx + httpasm_quic_params.reserved_id]
    test    rax, rax
    jz      .params
    sub     rax, 27
    jb      .refused
    xor     edx, edx
    mov     ecx, 31
    div     rcx
    test    rdx, rdx
    jnz     .refused                        ; not 31 * N + 27
.params:
    xor     esi, esi                        ; the identifier
.param:
    cmp     esi, HTTPASM_QUIC_TP_VERSION_INFORMATION
    ja      .tail
    bt      r15, rsi
    jnc     .param_next
    cmp     esi, HTTPASM_QUIC_TP_ORIGINAL_DCID
    je      .cid
    cmp     esi, HTTPASM_QUIC_TP_RESET_TOKEN
    je      .token
    cmp     esi, HTTPASM_QUIC_TP_DISABLE_MIGRATION
    je      .empty
    cmp     esi, HTTPASM_QUIC_TP_PREFERRED_ADDRESS
    je      .preferred
    cmp     esi, HTTPASM_QUIC_TP_INITIAL_SCID
    je      .cid
    cmp     esi, HTTPASM_QUIC_TP_RETRY_SCID
    je      .cid
    cmp     esi, HTTPASM_QUIC_TP_VERSION_INFORMATION
    je      .versions
    ; An integer, checked as the reader checks it.
    lea     rax, [rel qp_integer_field]
    movzx   eax, byte [rax + rsi]
    mov     rax, [rbx + rax]
    cmp     esi, HTTPASM_QUIC_TP_MAX_UDP_PAYLOAD
    jne     .w_not_udp
    cmp     rax, HTTPASM_QUIC_TP_MIN_UDP
    jb      .refused
.w_not_udp:
    cmp     esi, HTTPASM_QUIC_TP_STREAMS_BIDI
    je      .w_streams
    cmp     esi, HTTPASM_QUIC_TP_STREAMS_UNI
    jne     .w_not_streams
.w_streams:
    mov     rcx, HTTPASM_QUIC_STREAMS_MAX
    cmp     rax, rcx
    ja      .refused
.w_not_streams:
    cmp     esi, HTTPASM_QUIC_TP_ACK_DELAY_EXPONENT
    jne     .w_not_exponent
    cmp     rax, HTTPASM_QUIC_TP_MAX_ACK_EXPONENT
    ja      .refused
.w_not_exponent:
    cmp     esi, HTTPASM_QUIC_TP_MAX_ACK_DELAY
    jne     .w_not_delay
    cmp     rax, HTTPASM_QUIC_TP_ACK_DELAY_LIMIT
    jae     .refused
.w_not_delay:
    cmp     esi, HTTPASM_QUIC_TP_CID_LIMIT
    jne     .w_integer
    cmp     rax, HTTPASM_QUIC_TP_DEFAULT_CID_LIMIT
    jb      .refused
.w_integer:
    call    .put_integer
    jc      .refused
.param_next:
    inc     esi
    jmp     .param

.cid:
    ; A connection ID parameter: its length field, then the ID (20 octets at most).
    lea     r8, [rbx + httpasm_quic_params.original_dcid]
    movzx   ecx, byte [rbx + httpasm_quic_params.original_dcid_length]
    cmp     esi, HTTPASM_QUIC_TP_INITIAL_SCID
    jne     .w_cid_retry
    lea     r8, [rbx + httpasm_quic_params.initial_scid]
    movzx   ecx, byte [rbx + httpasm_quic_params.initial_scid_length]
.w_cid_retry:
    cmp     esi, HTTPASM_QUIC_TP_RETRY_SCID
    jne     .w_cid_put
    lea     r8, [rbx + httpasm_quic_params.retry_scid]
    movzx   ecx, byte [rbx + httpasm_quic_params.retry_scid_length]
.w_cid_put:
    cmp     ecx, HTTPASM_QUIC_CID_MAX
    ja      .refused
    call    .put_octets
    jc      .refused
    jmp     .param_next

.token:
    lea     r8, [rbx + httpasm_quic_params.stateless_reset_token]
    mov     ecx, 16
    call    .put_octets
    jc      .refused
    jmp     .param_next

.empty:
    xor     ecx, ecx
    call    .put_octets
    jc      .refused
    jmp     .param_next

.preferred:
    ; Figure 22: 41 octets beside the connection ID (1 to 20).
    movzx   eax, byte [rbx + httpasm_quic_params.preferred_cid_length]
    lea     ecx, [rax - 1]
    cmp     ecx, HTTPASM_QUIC_CID_MAX - 1
    ja      .refused
    lea     rcx, [rax + 41]
    call    .put_header
    jc      .refused
    mov     ecx, [rbx + httpasm_quic_params.preferred_ipv4]
    mov     [rdi], ecx
    movzx   ecx, word [rbx + httpasm_quic_params.preferred_ipv4_port]
    rol     cx, 8
    mov     [rdi + 4], cx
    movdqu  xmm0, [rbx + httpasm_quic_params.preferred_ipv6]
    movdqu  [rdi + 6], xmm0
    movzx   ecx, word [rbx + httpasm_quic_params.preferred_ipv6_port]
    rol     cx, 8
    mov     [rdi + 22], cx
    mov     [rdi + 24], al
    add     rdi, 25
    push    rsi
    lea     rsi, [rbx + httpasm_quic_params.preferred_cid]
    mov     ecx, eax
    rep     movsb
    pop     rsi
    movdqu  xmm0, [rbx + httpasm_quic_params.preferred_token]
    movdqu  [rdi], xmm0
    add     rdi, 16
    jmp     .param_next

.versions:
    ; version_information: the chosen version, then the available ones; no zero; a client's
    ; chosen one among its available ones (RFC9368-3-7.2.1#1, 4-3#4).
    mov     eax, [rbx + httpasm_quic_params.chosen_version]
    test    eax, eax
    jz      .refused
    bswap   eax
    mov     r9d, eax                        ; the chosen one, network order
    mov     r10d, [rbx + httpasm_quic_params.available_count]
    mov     r11, [rbx + httpasm_quic_params.available_versions]
    xor     edx, edx                        ; found
    xor     ecx, ecx
.w_version:
    cmp     rcx, r10
    jae     .w_versions_checked
    mov     eax, [r11 + rcx * 4]
    test    eax, eax
    jz      .refused
    cmp     eax, r9d
    jne     .w_version_next
    mov     edx, 1
.w_version_next:
    inc     rcx
    jmp     .w_version
.w_versions_checked:
    test    r12d, r12d
    jnz     .w_versions_put
    test    edx, edx
    jz      .refused
.w_versions_put:
    lea     rcx, [r10 * 4 + 4]
    call    .put_header
    jc      .refused
    mov     [rdi], r9d
    add     rdi, 4
    push    rsi
    mov     rsi, r11
    lea     rcx, [r10 * 4]
    rep     movsb
    pop     rsi
    jmp     .param_next

.tail:
    ; max_datagram_frame_size, grease_quic_bit, then the reserved parameter.
    bt      r15, HTTPASM_QUIC_TP_MAX_DATAGRAM
    jnc     .w_grease
    mov     esi, HTTPASM_QUIC_TP_MAX_DATAGRAM
    mov     rax, [rbx + httpasm_quic_params.max_datagram_frame_size]
    call    .put_integer
    jc      .refused
.w_grease:
    bt      r15, HTTPASM_QUIC_TP_GREASE_BIT
    jnc     .w_reserved
    mov     esi, HTTPASM_QUIC_TP_GREASE_QUIC_BIT
    xor     ecx, ecx
    call    .put_octets
    jc      .refused
.w_reserved:
    mov     rsi, [rbx + httpasm_quic_params.reserved_id]
    test    rsi, rsi
    jz      .ok
    xor     ecx, ecx
    call    .put_octets
    jc      .refused
.ok:
    mov     rax, rdi
    sub     rax, r14
.done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.refused:
    mov     rax, -1
    jmp     .done

; .put_header: identifier rsi and a length rcx, room for rcx more octets checked; CF set when
; they do not fit. Keeps rax, rsi, rcx (the length), r8; clobbers rdx.
.put_header:
    push    rax
    push    rcx
    mov     rax, rsi
    call    ha_quic_varint_put
    jc      .put_header_failed
    mov     rax, [rsp]                      ; the length
    call    ha_quic_varint_put
    jc      .put_header_failed
    mov     rcx, [rsp]
    mov     rax, r13
    sub     rax, rdi
    cmp     rcx, rax
    ja      .put_header_failed              ; the value does not fit
    pop     rcx
    pop     rax
    clc
    ret
.put_header_failed:
    pop     rcx
    pop     rax
    stc
    ret

; .put_octets: identifier rsi, rcx octets from r8. CF set when they do not fit.
.put_octets:
    call    .put_header
    jc      .put_failed
    push    rsi
    mov     rsi, r8
    rep     movsb
    pop     rsi
    clc
    ret

; .put_integer: identifier rsi, the integer rax in its shortest encoding. CF set when it does not
; fit or exceeds 2^62 - 1.
.put_integer:
    mov     rcx, rax
    shr     rcx, 62
    jnz     .put_failed                     ; no encoding holds it
    push    rax
    mov     ecx, 1
    cmp     rax, 63
    jbe     .put_integer_sized
    mov     ecx, 2
    cmp     rax, 16383
    jbe     .put_integer_sized
    mov     ecx, 4
    cmp     rax, 0x3FFFFFFF
    jbe     .put_integer_sized
    mov     ecx, 8
.put_integer_sized:
    call    .put_header
    pop     rax
    jc      .put_failed
    call    ha_quic_varint_put
    ret                                     ; (its CF)
.put_failed:
    stc
    ret
.end:
