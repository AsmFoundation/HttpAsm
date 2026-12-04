; =============================================================================
; tls/verify.asm - the engines' validation of the peer's chain (M3 step 6f): with a trust store in
; a configuration, the engine judges the certificate_list the peer sends - for a client, first its
; end entity against the connection's reference identity (asn1/identity.asm, RFC 9525: 6g put it
; first, as OpenSSL's verify_chain checks the host before any signature and Go's Verify before it
; builds a chain, so a chain for another name costs one certificate read, not a search), then a
; path to an anchor of the store (asn1/chain.asm's httpasm_chain_verify, which validates each
; candidate path by asn1/path.asm's RFC 5280 6.1) - and a chain that fails ends the handshake
; with the alert for its reason (RFC 9846 6.2). httpasm.h's "The engines' validation" is the
; contract; tls/client.asm and tls/server.asm call ha_tls_peer_validate where they keep a peer's
; Certificate, tls/config.asm sizes the room, client_init canonicalizes the reference.
;
; The room (VS_* below): a connection with a store validates in its own memory, a span its init
; carves after the others - the bound it was sized for, the reference identity in a canonical
; form and that form's SHA-256 (what a client's session binds), the last httpasm_chain_result,
; the chain's pointer and length arrays, and httpasm_chain_work(bound)'s room for the search:
; nothing is allocated, and no validation fails for want of memory. Decisions (docs/DESIGN.md M3
; 6f): the room in the connection's memory - a callback allocator would fail mid-handshake, a
; room shared by connections would serialize their handshakes or race them, and the stack would
; carry 140 KiB frames; the validation at the Certificate, before its CertificateVerify, as
; OpenSSL, BoringSSL and Go make it; each path error's alert as OpenSSL's ssl_x509err2alert and
; Go's choose it where RFC 9846 6.2's descriptions leave room (vp_alerts).
;
; Everything here is public - certificates, names, the store's anchors: nothing is constant time.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"

extern httpasm_certificate_read             ; asn1/x509.asm (6g: the end entity, read for its name first)
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern httpasm_chain_work                   ; asn1/chain.asm
extern httpasm_chain_verify
extern ha_chain_leaf
extern ha_chain_policies
extern httpasm_identity_dns                 ; asn1/identity.asm
extern httpasm_identity_ip
extern httpasm_identity_host
extern httpasm_ip_parse
extern ha_tls_now                           ; tls/engine.asm
extern httpasm_ct_check                     ; asn1/ct.asm (8b: the peer's SCTs judged)
extern ha_ct_staple_list

; The validation's room: tls/engine.inc's VS_* layout (client_init and server_init carve it, the
; first canonicalizes the reference into its frame with that layout). Its invariants:
    times -(VS_REFERENCE != VS_KIND + 1) db 0       ; (the hash runs over the kind, then the octets)
    times -(VS_STAPLES != VS_LENGTH + 2) db 0       ; (7c) the spare octet after the length's word,
    times -(VS_KIND != VS_STAPLES + 1) db 0         ; before the kind: outside the hash
    times -(VS_HASH < VS_REFERENCE + 256) db 0
    times -(VS_RESULT < VS_HASH + 32) db 0
    times -(VS_CERTS < VS_RESULT + httpasm_chain_result_size) db 0
    times -(httpasm_chain_result_size != 64) db 0   ; (httpasm_tls13_peer_verified copies 8 qwords)
    times -(VS_CT != VS_RESULT + httpasm_chain_result_size) db 0     ; (8b) the CT result next,
    times -(VS_SCT != VS_CT + httpasm_ct_result_size) db 0           ; then the leaf entry's list,
    times -(VS_SCT_LENGTH != VS_SCT + 8) db 0                        ; then the arrays
    times -(VS_CERTS != VS_SCT_LENGTH + 8) db 0
    times -((VS_CT % 8) + (VS_SCT % 8) != 0) db 0
    times -((VS_RESULT % 8) + (VS_CERTS % 8) != 0) db 0

KIND_NAME       equ 1       ; VS_KIND: a DNS name

section .rodata

; Each HTTPASM_PATH_ERROR_*'s alert (RFC 9846 6.2), indexed by the error: certificate_expired
; for 6.2's "expired or is not currently valid"; unknown_ca where no path reaches an anchor (or
; none within a path's bound: OpenSSL's CERT_CHAIN_TOO_LONG -> unknown_ca); unsupported_certificate
; for what the library does not take - a key, a critical extension, a constrained name form - and
; an extKeyUsage without the role's purpose (OpenSSL's INVALID_PURPOSE and
; UNHANDLED_CRITICAL_EXTENSION); certificate_unknown for the search's bounds (WORK: "some other
; issue ... rendering it unacceptable"); bad_certificate for the rest - a certificate corrupt, a
; signature that does not verify (6.2's own words, where OpenSSL says decrypt_error and Go
; bad_certificate), a rule of the path broken - and a signature under an algorithm the library
; does not verify (ALGORITHM): RFC 9846 4.5.1.3-4 names bad_certificate for MD5's (MUST) and
; SHA-1's (RECOMMENDED), which certsig.asm refuses with every other algorithm it does not take,
; as Go answers its InsecureAlgorithmError.
vp_alerts:
    db HTTPASM_TLS_ALERT_INTERNAL_ERROR             ; 0 NONE: never looked up (a valid path) after
                                                    ; httpasm_chain_verify's -1; (7d3) a
                                                    ; configuration's search's -1 without an
                                                    ; error is its own failure, never a pass
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 1 MALFORMED
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 2 UNSIGNED (RFC 9925: never in a path)
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 3 ALGORITHM (4.5.1.3-4: MD5, SHA-1)
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 4 SIGNATURE
    db HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE    ; 5 KEY
    db HTTPASM_TLS_ALERT_CERTIFICATE_EXPIRED        ; 6 NOT_YET_VALID
    db HTTPASM_TLS_ALERT_CERTIFICATE_EXPIRED        ; 7 EXPIRED
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 8 ISSUER
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 9 NOT_CA
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 10 PATH_LENGTH
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 11 KEY_USAGE
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 12 NAME
    db HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE    ; 13 NAME_FORM
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 14 POLICY
    db HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE    ; 15 CRITICAL
    db HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE    ; 16 PURPOSE
    db HTTPASM_TLS_ALERT_UNKNOWN_CA                 ; 17 LENGTH
    db HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN        ; 18 WORK
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 19 DUPLICATE
    db HTTPASM_TLS_ALERT_UNKNOWN_CA                 ; 20 UNTRUSTED
    db HTTPASM_TLS_ALERT_BAD_CERTIFICATE            ; 21 PROFILE (6g, HTTPASM_PATH_STRICT: a rule of the
                                                    ; profile broken - a certificate the CA got wrong)
    db HTTPASM_TLS_ALERT_CERTIFICATE_REVOKED        ; 22 REVOKED (7a: 6.2's own alert)
    db HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN        ; 23 REVOCATION_UNKNOWN (7a: "some other issue
                                                    ; ... rendering it unacceptable"; OpenSSL's
                                                    ; UNABLE_TO_GET_CRL answers unknown_ca, which
                                                    ; would say no anchor was found)
vp_alerts_end:
    times -(vp_alerts_end - vp_alerts != HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN + 1) db 0

section .text

; -----------------------------------------------------------------------------
; ha_tls_verify_room: rdi = n, the certificates a list may hold to be validated (1 to
;   HTTPASM_CHAIN_MAX: callers bound it), rsi = (7d3) the configuration's verify_room (0 without a
;   search of its own; HTTPASM_TLS_VERIFY_ROOM_MAX at most: ha_tls_config_verify refused more) ->
;   rax = the validation room's octets for it: VS_CERTS, the four arrays (32 n octets: the
;   certificates' pointers and lengths, and - 7c - the stapled responses', at most one an entry)
;   and the search's room - httpasm_chain_work(n), or verify_room when larger - rounded up to 64
;   (the spans carved after it keep their alignment). Clobbers rax, rcx, rdx, rdi and the flags.
; -----------------------------------------------------------------------------
global ha_tls_verify_room:function hidden (ha_tls_verify_room.end - ha_tls_verify_room)
align 16
ha_tls_verify_room:
    push    rsi
    push    rdi
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the call)
    call    httpasm_chain_work              ; (n <= HTTPASM_CHAIN_MAX: a size, never SIZE_MAX)
    add     rsp, 8
    pop     rdx
    pop     rsi
    cmp     rax, rsi
    cmovb   rax, rsi                        ; (7d3) the search's room: the larger of the two
    shl     rdx, 5                          ; the arrays: a pointer and a length a certificate,
                                            ; and a staple's pointer and length an entry (7c)
    lea     rax, [rax + rdx + VS_CERTS + 63]
    and     rax, -64
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_search_room: edi = the room's bound (VS_MAX), rsi = a configuration (either role's) ->
;   rax = the octets the search may use of the room the bound sized: httpasm_chain_work(bound), or
;   (7d3) the configuration's verify_room when larger - what ha_tls_verify_room counted, so the
;   search never runs past the room (a configuration switched to, 4f, had its verify_room held to
;   the started one's: tls/server.asm's .sni_switch). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_tls_search_room:
    push    rsi                             ; (one push: rsp 16-aligned at the call)
    call    httpasm_chain_work
    pop     rsi
    mov     rcx, [rsi + httpasm_tls13_server_config.verify_room]
    cmp     rax, rcx
    cmovb   rax, rcx
    ret

; -----------------------------------------------------------------------------
; ha_tls_config_verify: rbx = a configuration (either role's: the validation fields sit at one
;   offset in both, tls/config.asm asserts it), esi = 1 for a client's, 0 for a server's ->
;   rax = the validation room a connection of it needs (ha_tls_verify_room of its chain_max; 0
;   is HTTPASM_TLS_CHAIN_DEFAULT), 0 without a trust store, or -1 when the fields are apart: a
;   store without a clock (validity is judged at its time), a server's store without client
;   authentication's flags (no client certificate would ever be asked for), chain_max past
;   HTTPASM_CHAIN_MAX, a verify_flags bit not one of the five a configuration takes
;   (httpasm_path_options' EXPLICIT_POLICY, INHIBIT_MAPPING, INHIBIT_ANY_POLICY, ANCHOR_AS_GIVEN
;   and - 6g - STRICT; DEPTH asks a field no configuration has), policies
;   httpasm_chain_verify would refuse (a length without them, a pointer without a length, or
;   anything but OBJECT IDENTIFIERs: ha_chain_policies), (7a) revocation flags other than
;   HTTPASM_REVOCATION_END_ENTITY and _SOFT, or beside neither a CRL store nor (7c)
;   HTTPASM_TLS_STATUS_REQUEST, reserved6 set, (7d3) a verify_context or verify_room without a
;   verify, a verify_room past HTTPASM_TLS_VERIFY_ROOM_MAX, (8b) CT logs without their count or a
;   count without logs, a CT policy whose reserved field is set (httpasm_ct_check would refuse
;   every handshake's: internal_error), a policy or HTTPASM_TLS_CT_SOFT without logs - or, without
;   a trust store, any of those fields set (crls, verify and ct_logs among them) or (7c)
;   HTTPASM_TLS_STATUS_REQUEST or (8b) HTTPASM_TLS_CT_SOFT: they would do nothing, and a caller who
;   set them meant the engine to validate. Clobbers the caller-saved registers; rbx kept.
; -----------------------------------------------------------------------------
global ha_tls_config_verify:function hidden (ha_tls_config_verify.end - ha_tls_config_verify)
align 16
ha_tls_config_verify:
    push    r12                             ; (one push: rsp 16-aligned at the calls)
    mov     r12d, esi                       ; the role
    cmp     dword [rbx + httpasm_tls13_server_config.reserved6], 0
    jne     .refused                        ; (7a) a reserved field set
    cmp     qword [rbx + httpasm_tls13_server_config.trust], 0
    jne     .store
    ; no store: every validation field zero
    mov     eax, [rbx + httpasm_tls13_server_config.chain_max]
    or      eax, [rbx + httpasm_tls13_server_config.verify_flags]
    or      eax, [rbx + httpasm_tls13_server_config.revocation]
    or      rax, [rbx + httpasm_tls13_server_config.policies]
    or      rax, [rbx + httpasm_tls13_server_config.policies_length]
    or      rax, [rbx + httpasm_tls13_server_config.crls]
    or      rax, [rbx + httpasm_tls13_server_config.verify]          ; (7d3)
    or      rax, [rbx + httpasm_tls13_server_config.verify_context]
    or      rax, [rbx + httpasm_tls13_server_config.verify_room]
    or      rax, [rbx + httpasm_tls13_server_config.ct_logs]         ; (8b)
    or      rax, [rbx + httpasm_tls13_server_config.ct_log_count]
    or      rax, [rbx + httpasm_tls13_server_config.ct_policy]
    jnz     .refused
    ; (7c) asking for the peer's staples needs the validation that judges them; (8b) so does
    ; judging its SCTs softly
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_STATUS_REQUEST | HTTPASM_TLS_CT_SOFT
    jnz     .refused
    xor     eax, eax
    jmp     .out
.store:
    cmp     qword [rbx + httpasm_tls13_server_config.time], 0
    je      .refused                        ; no clock to judge validity by
    ; (8b) Certificate Transparency: the logs with their count, or neither (a count without logs
    ; would read nothing; logs without a count judge none); the policy's reserved field zero; a
    ; policy and HTTPASM_TLS_CT_SOFT only beside logs (alone they would govern nothing)
    mov     rax, [rbx + httpasm_tls13_server_config.ct_logs]
    mov     rcx, [rbx + httpasm_tls13_server_config.ct_log_count]
    test    rax, rax
    setnz   dl
    test    rcx, rcx
    setnz   cl
    cmp     dl, cl
    jne     .refused
    test    rax, rax
    jnz     .ct_policy
    cmp     qword [rbx + httpasm_tls13_server_config.ct_policy], 0
    jne     .refused
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_CT_SOFT
    jnz     .refused
    jmp     .ct_checked
.ct_policy:
    mov     rax, [rbx + httpasm_tls13_server_config.ct_policy]
    test    rax, rax
    jz      .ct_checked                     ; (NULL: httpasm_ct_check's defaults)
    cmp     dword [rax + httpasm_ct_policy.reserved], 0
    jne     .refused
.ct_checked:
    ; (7a) revocation: its flags HTTPASM_REVOCATION_* alone, and only beside what they govern - a
    ; CRL store, or (7c) the peer's staples asked for (flags beside neither would judge nothing)
    mov     eax, [rbx + httpasm_tls13_server_config.revocation]
    test    eax, ~(HTTPASM_REVOCATION_END_ENTITY | HTTPASM_REVOCATION_SOFT)
    jnz     .refused
    test    eax, eax
    jz      .roles
    cmp     qword [rbx + httpasm_tls13_server_config.crls], 0
    jne     .roles
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .refused
.roles:
    test    r12d, r12d
    jnz     .flags
    test    dword [rbx + httpasm_tls13_server_config.flags], HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_CLIENT_AUTH_POST
    jz      .refused                        ; a server that never asks for a client's chain
.flags:
    test    dword [rbx + httpasm_tls13_server_config.verify_flags], ~(HTTPASM_PATH_EXPLICIT_POLICY | HTTPASM_PATH_INHIBIT_MAPPING | HTTPASM_PATH_INHIBIT_ANY_POLICY | HTTPASM_PATH_ANCHOR_AS_GIVEN | HTTPASM_PATH_STRICT)
    jnz     .refused
    cmp     dword [rbx + httpasm_tls13_server_config.chain_max], HTTPASM_CHAIN_MAX
    ja      .refused
    ; the user-initial-policy-set: both fields or neither, then OBJECT IDENTIFIERs alone - judged
    ; here once, where a refusal is the caller's to fix (each validation would answer -2)
    mov     rdi, [rbx + httpasm_tls13_server_config.policies]
    mov     rsi, [rbx + httpasm_tls13_server_config.policies_length]
    test    rdi, rdi
    setnz   al
    test    rsi, rsi
    setnz   cl
    cmp     al, cl
    jne     .refused                        ; a pointer without octets, or octets without one
    call    ha_chain_policies
    test    eax, eax
    jnz     .refused
    ; (7d3) the search of the caller's: a context and a room only beside it, the room bounded (the
    ; connection's memory sums it: a bound keeps every sum far from a carry)
    cmp     qword [rbx + httpasm_tls13_server_config.verify], 0
    jne     .search
    mov     rax, [rbx + httpasm_tls13_server_config.verify_context]
    or      rax, [rbx + httpasm_tls13_server_config.verify_room]
    jnz     .refused
.search:
    mov     eax, HTTPASM_TLS_VERIFY_ROOM_MAX
    cmp     [rbx + httpasm_tls13_server_config.verify_room], rax
    ja      .refused
    mov     edi, [rbx + httpasm_tls13_server_config.chain_max]
    test    edi, edi
    jnz     .sized
    mov     edi, HTTPASM_TLS_CHAIN_DEFAULT
.sized:
    mov     rsi, [rbx + httpasm_tls13_server_config.verify_room]
    call    ha_tls_verify_room
    jmp     .out
.refused:
    mov     rax, -1
.out:
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_verify_reference: rdi = a reference area (the VS layout's VS_LENGTH .. VS_RESULT, at its
;   VS_* offsets: client_init's frame, before the connection is written), rsi = a host - the
;   options' identity, or the server_name - rdx = its octets -> eax 0 with the area holding the
;   host's canonical form - an IP literal (RFC 3986's IPv4address, an IPv6address bare or in
;   "[...]"): VS_KIND 4 or 16 and its octets; a name: VS_KIND 1, ASCII letters lowered and an
;   absolute name's trailing dot left out - and VS_HASH its SHA-256 over the kind and the octets;
;   or -1 when the host is no reference identity (httpasm_identity_host's -1: a name outside
;   preferred syntax - an underscore, a U-label, an all-digit last label - a bracketed host that
;   is no IPv6 address, more than 255 octets, none). Clobbers the caller-saved registers.
; Frame: an empty httpasm_x509_extensions - httpasm_identity_host over no names answers 0 for a
;   reference and -1 for anything else: the library's own syntax judges the host, once.
; -----------------------------------------------------------------------------
VR_EXT          equ 0                       ; httpasm_x509_extensions, zeroed: no names
VR_FRAME        equ (httpasm_x509_extensions_size + 15) & -16
    times -(httpasm_x509_extensions_size % 8 != 0) db 0

global ha_tls_verify_reference:function hidden (ha_tls_verify_reference.end - ha_tls_verify_reference)
align 16
ha_tls_verify_reference:
    push    rbx
    push    r12
    push    r13                             ; (3 pushes + VR_FRAME, a multiple of 16: aligned)
    sub     rsp, VR_FRAME
    mov     rbx, rdi                        ; the area
    mov     r12, rsi                        ; the host
    mov     r13, rdx
    mov     eax, -1
    lea     rcx, [r13 - 1]
    cmp     rcx, 255 - 1
    ja      .out                            ; none, or past the area's room
    lea     rdi, [rsp + VR_EXT]
    xor     eax, eax
    mov     ecx, httpasm_x509_extensions_size / 8
    rep     stosq
    lea     rdi, [rsp + VR_EXT]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_identity_host
    test    eax, eax
    js      .out                            ; no reference identity (-1)
    ; an IP literal: bracketed (identity_host took it, so it is an IPv6 address), or bare
    lea     rdi, [rbx + VS_REFERENCE]
    mov     rsi, r12
    mov     rdx, r13
    cmp     byte [r12], '['
    jne     .literal
    inc     rsi
    sub     rdx, 2
.literal:
    call    httpasm_ip_parse                ; -> 4, 16, or -1 (a name)
    test    eax, eax
    js      .name
    mov     [rbx + VS_KIND], al
    mov     [rbx + VS_LENGTH], ax
    jmp     .hash
.name:
    ; a name: its octets lowered, an absolute name's one trailing dot left out (identity_dns
    ; leaves it out the same way: one reference, one form - and one hash for a session)
    mov     rcx, r13
    cmp     byte [r12 + rcx - 1], '.'
    jne     .copy
    dec     rcx                             ; (identity_host took the name: more than the dot)
.copy:
    mov     byte [rbx + VS_KIND], KIND_NAME
    mov     [rbx + VS_LENGTH], cx
    xor     edx, edx
.lower:
    movzx   eax, byte [r12 + rdx]
    lea     esi, [rax - 'A']
    cmp     esi, 'Z' - 'A'
    ja      .lowered
    or      eax, 0x20
.lowered:
    mov     [rbx + VS_REFERENCE + rdx], al
    inc     rdx
    cmp     rdx, rcx
    jb      .lower
.hash:
    movzx   esi, word [rbx + VS_LENGTH]
    inc     esi                             ; the kind and the octets
    lea     rdi, [rbx + VS_KIND]
    lea     rdx, [rbx + VS_HASH]
    call    httpasm_sha256
    xor     eax, eax
.out:
    add     rsp, VR_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_verify_init: rbx = the connection (zeroed by its init, the configuration kept), rdi =
;   its validation room (ha_tls_verify_room(n) octets of the caller's memory), esi = n (the
;   configuration's chain_max, its default taken), rdx = a reference area ha_tls_verify_reference
;   filled (a client's) or 0 (a server's: no identity) -> the room's head written - VS_MAX, the
;   reference and its hash, or zeros - and .verify set. The rest of the room is the search's to
;   write. A leaf: clobbers rax, rcx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_tls_verify_init:function hidden (ha_tls_verify_init.end - ha_tls_verify_init)
align 16
ha_tls_verify_init:
    mov     [rbx + httpasm_tls13_connection.verify], rdi
    mov     [rdi + VS_MAX], esi
    add     rdi, VS_LENGTH
    mov     ecx, VS_RESULT - VS_LENGTH
    test    rdx, rdx
    jz      .none
    lea     rsi, [rdx + VS_LENGTH]
    rep     movsb                           ; the reference and its hash
    ret
.none:
    xor     eax, eax
    rep     stosb                           ; no identity: kind 0 (the memory held anything)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tls_peer_validate: rbx = the connection, the peer's certificate_list just kept in its
;   peer-chain span (.peer, .peer_length; .peer_count entries, 1 at least - an empty client
;   Certificate is never validated) -> (7d3: the search is the configuration's verify when it has
;   one - httpasm_chain_verify's contract, its context first, the room sized for it; any answer of
;   its but 0 and -1, -2 among them, or a -1 whose error the table does not know, NONE among them,
;   is internal_error; after its 0 the end entity's extensions are the engine's own reading, a
;   client's read for its name and a server's read then, never anything in the search's room)
;   eax = 0 when the configuration has no trust store
;   (nothing judged: the caller's, as in M2) or when the chain is valid - a path from it to an
;   anchor of the store, under clientAuth for a client's chain and serverAuth for a server's, at
;   the clock's time, under the configuration's flags and policies, its end entity's keyUsage
;   allowing digitalSignature when present (RFC 9846 4.5.1.2), and for a server's chain its end
;   entity the reference identity's (the room's, or with ECH rejected the offered config's
;   public_name: RFC 9849 6.1.7) - .verified then 1; or minus the alert that ends the handshake:
;   vp_alerts' for the path's error, unsupported_certificate for a keyUsage without
;   digitalSignature, bad_certificate for an end entity that does not name the
;   reference (RFC 9525 6.6), certificate_unknown for a list longer than the room's bound or the
;   configuration's chain_max (the smaller: a configuration the SNI callback switched to, or one
;   edited since, never passes the room it was given), internal_error for a clock that cannot be
;   read, or a store the connection has no room for (a configuration switched to or edited to
;   one: its init sized none). .verified is 0 until the chain is valid (each Certificate is
;   judged anew: a post-handshake one replaces the handshake's). (6g) A client judges the name
;   first, on the list's first certificate - the end entity of every path the search could
;   build - before a path is searched: a chain for another name is bad_certificate after one
;   certificate's read, whatever else is wrong with it (a chain that also has no path to an
;   anchor answered unknown_ca before); one whose first certificate does not read is
;   bad_certificate, as the path's MALFORMED was. Clobbers the caller-saved registers; rbx kept.
;   (7c) Every entry's stapled response (status_request: TS_ASKED, ha_tls_peer_leaf's policy) is
;   kept in the room's staples' arrays (VS_STAPLES of them, the leaf's first) and judged with the
;   CRLs - evidence for whichever certificate its CertID names (7b's rules); the end entity's own
;   staple (TS_PEER_LEAF) must be the response whose word its status took (the path result's
;   ocsp: 0) - RFC 6066 8's "satisfactory" - or the handshake ends bad_certificate_status_response,
;   as it does for an end entity left undetermined with its staple.
;   (8b) With the configuration's CT logs, once the path is valid and the staple satisfactory: the
;   end entity's SCTs judged (httpasm_ct_check, the result in the room's VS_CT, TS_CT_JUDGED) -
;   the certificate's own, its entry's signed_certificate_timestamp (the walk keeps the leaf's in
;   VS_SCT) and its staple's single response's (ha_ct_staple_list) - against the logs and the
;   policy at the validation's time, the precertificate's issuer key the path's; a chain that does
;   not comply ends the handshake certificate_unknown, unless HTTPASM_TLS_CT_SOFT.
; Frame: the stack arguments of httpasm_chain_verify (work, work_size), httpasm_path_options,
;   (6g) the end entity read for its name - (7d3) or, a server's, read after a configuration's
;   search answered 0 - and (7a) the httpasm_revocation the options point at
;   when the configuration has a CRL store - (7c) or asks for staples (HTTPASM_TLS_STATUS_REQUEST)
;   - (each path's certificates judged by it: a revoked one is certificate_revoked, one of
;   undetermined status certificate_unknown unless soft), (8b) the path's issuer read for its key
;   and the httpasm_ct_input of the CT judgment.
; -----------------------------------------------------------------------------
VP_ARGS         equ 0                       ; [0] the work room, [8] its octets
VP_OPTIONS      equ 16                      ; httpasm_path_options (48)
VP_CERT         equ VP_OPTIONS + httpasm_path_options_size  ; (6g) httpasm_certificate
VP_EXT          equ VP_CERT + ((httpasm_certificate_size + 15) & ~15)   ; its httpasm_x509_extensions
VP_REVOCATION   equ VP_EXT + ((httpasm_x509_extensions_size + 15) & ~15) ; (7a) httpasm_revocation
VP_ISSUER       equ VP_REVOCATION + ((httpasm_revocation_size + 15) & ~15)  ; (8b) the path's issuer, read
VP_CT           equ VP_ISSUER + ((httpasm_certificate_size + 15) & ~15)     ; (8b) httpasm_ct_input
VP_FRAME        equ (VP_CT + httpasm_ct_input_size + 15) & ~15 ; (5 pushes + it: aligned at the calls)
    times -(VP_FRAME % 16 != 0) db 0
    times -(httpasm_revocation_size != 64) db 0     ; (its six reserved qwords zeroed: .options)

global ha_tls_peer_validate:function hidden (ha_tls_peer_validate.end - ha_tls_peer_validate)
align 16
ha_tls_peer_validate:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, VP_FRAME
    mov     byte [rbx + httpasm_tls13_connection.verified], 0
    and     byte [rbx + httpasm_tls13_connection.staple], ~(TS_CT_JUDGED | TS_CT_COMPLIANT) ; (8b: anew)
    mov     r12, [rbx + httpasm_tls13_connection.config]
    xor     eax, eax
    cmp     qword [r12 + httpasm_tls13_server_config.trust], 0
    je      .out                            ; no store: the chain is the caller's to judge
    mov     r13, [rbx + httpasm_tls13_connection.verify]
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
    test    r13, r13
    jz      .out                            ; a store the connection has no room for
    ; the bound: the room's, or the configuration's chain_max when it is smaller
    mov     ebp, [r13 + VS_MAX]
    mov     ecx, [r12 + httpasm_tls13_server_config.chain_max]
    test    ecx, ecx
    jnz     .bounded
    mov     ecx, HTTPASM_TLS_CHAIN_DEFAULT
.bounded:
    cmp     ecx, ebp
    cmovb   ebp, ecx
    mov     r14d, [rbx + httpasm_tls13_connection.peer_count]
    mov     eax, -HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN
    cmp     r14, rbp
    ja      .out                            ; more certificates than this connection validates
    ; the arrays: each CertificateEntry's cert_data (a uint24 length, the DER) and (7c) its
    ; extensions walked for a stapled response (a status_request's CertificateStatus: its
    ; OCSPResponse after the extension's header, status_type and uint24 length - xc_status
    ; checked its shape, ha_tls_peer_leaf that we asked) - the list was read whole when it came
    ; (httpasm_tls13_certificate_read: each block walked, no type twice), so the walk stays
    ; inside it, and the staples, one an entry at most, fit their VS_MAX arrays (the bound above)
    mov     rsi, [rbx + httpasm_tls13_connection.peer]
    mov     r8d, [r13 + VS_MAX]
    lea     rdi, [r13 + VS_CERTS]           ; the pointers
    lea     r9, [rdi + r8 * 8]              ; the lengths
    lea     r10, [r9 + r8 * 8]              ; (7c) the staples' pointers
    lea     r11, [r10 + r8 * 8]             ; and their lengths
    xor     r15d, r15d                      ; the staples kept (the leaf's first, when it has one)
    xor     ecx, ecx
    mov     [r13 + VS_SCT], rcx             ; (8b) the leaf entry's SCT list: none until one comes
    mov     [r13 + VS_SCT_LENGTH], rcx
.entry:
    movzx   eax, byte [rsi]
    shl     eax, 16
    movzx   edx, word [rsi + 1]
    xchg    dl, dh
    or      eax, edx                        ; cert_data's octets
    lea     rdx, [rsi + 3]
    mov     [rdi + rcx * 8], rdx
    mov     [r9 + rcx * 8], rax
    lea     rsi, [rdx + rax]                ; past cert_data: the extensions' uint16 length
    movzx   eax, word [rsi]
    xchg    al, ah
    lea     rdx, [rsi + rax + 2]            ; the block's end
    add     rsi, 2
.extension:
    cmp     rsi, rdx
    jae     .entry_done
    movzx   eax, word [rsi + 2]
    xchg    al, ah                          ; the extension's data octets
    cmp     word [rsi], 0x0500              ; status_request (5, big-endian)
    jne     .extension_sct
    lea     r8, [rsi + 8]                   ; its OCSPResponse
    mov     [r10 + r15 * 8], r8
    lea     r8, [rax - 4]                   ; its octets: the data less status_type and length
    mov     [r11 + r15 * 8], r8
    inc     r15d
.extension_sct:
    ; (8b) signed_certificate_timestamp (18, big-endian) in the leaf's entry: its list (xc_sct
    ; checked its shape; ha_tls_peer_leaf that we asked) - the end entity's TLS source; another
    ; entry's is not read (RFC 6962's SCTs are the end entity's)
    cmp     word [rsi], 0x1200
    jne     .extension_next
    test    ecx, ecx
    jnz     .extension_next
    lea     r8, [rsi + 4]
    mov     [r13 + VS_SCT], r8
    mov     [r13 + VS_SCT_LENGTH], rax
.extension_next:
    lea     rsi, [rsi + rax + 4]
    jmp     .extension
.entry_done:
    inc     ecx
    cmp     ecx, r14d
    jb      .entry
    mov     [r13 + VS_STAPLES], r15b        ; (at most VS_MAX: 64)
    ; (6g) a server's chain: its end entity must name the server this client meant to reach -
    ; judged first, on the list's first certificate (TLS 1.3's end entity, the first of every
    ; path the search builds), before any path is searched or signature verified: OpenSSL's
    ; verify_chain checks the host before the signatures, Go's Verify before it builds a chain
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .options
    lea     rdi, [rsp + VP_CERT]
    mov     rsi, [r13 + VS_CERTS]           ; certificates[0]
    mov     eax, [r13 + VS_MAX]
    mov     rdx, [r13 + VS_CERTS + rax * 8] ; lengths[0] (the lengths follow the VS_MAX pointers)
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .unread
    lea     rdi, [rsp + VP_EXT]
    lea     rsi, [rsp + VP_CERT]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .unread
    lea     rdi, [rsp + VP_EXT]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_ECH_REJECTED
    jz      .reference
    ; ECH rejected (RFC 9849 6.1.7): the outer handshake authenticates the client-facing
    ; server, for the offered config's public_name ([0] its octets, then the name)
    mov     rax, [rbx + httpasm_tls13_connection.ech]
    movzx   edx, byte [rax + ES_NAME]
    lea     rsi, [rax + ES_NAME + 1]
    call    httpasm_identity_dns
    jmp     .named
.reference:
    movzx   ecx, byte [r13 + VS_KIND]
    lea     rsi, [r13 + VS_REFERENCE]
    cmp     ecx, KIND_NAME
    jne     .address
    movzx   edx, word [r13 + VS_LENGTH]
    call    httpasm_identity_dns
    jmp     .named
.address:
    test    ecx, ecx
    jz      .internal                       ; (a client without a reference: init refuses one)
    mov     edx, ecx                        ; 4 or 16 octets
    call    httpasm_identity_ip
.named:
    cmp     eax, 1
    mov     eax, -HTTPASM_TLS_ALERT_BAD_CERTIFICATE
    jne     .out                            ; it names another service (or none: RFC 9525 6.6)
.options:
    ; the options: the clock's time in seconds, the configuration's flags and policies, the
    ; purpose the peer's role serves
    call    ha_tls_now                      ; -> rax ms, 0 when there is no reading
    test    rax, rax
    jz      .internal
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     [rsp + VP_OPTIONS + httpasm_path_options.time], rax
    mov     eax, [r12 + httpasm_tls13_server_config.verify_flags]
    mov     [rsp + VP_OPTIONS + httpasm_path_options.flags], eax
    mov     eax, HTTPASM_EKU_CLIENT_AUTH    ; a server judges a client's chain
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jz      .purpose
    mov     eax, HTTPASM_EKU_SERVER_AUTH    ; a client, a server's
.purpose:
    mov     [rsp + VP_OPTIONS + httpasm_path_options.purpose], eax
    mov     rax, [r12 + httpasm_tls13_server_config.policies]
    mov     [rsp + VP_OPTIONS + httpasm_path_options.policies], rax
    mov     rax, [r12 + httpasm_tls13_server_config.policies_length]
    mov     [rsp + VP_OPTIONS + httpasm_path_options.policies_length], rax
    xor     eax, eax
    mov     [rsp + VP_OPTIONS + httpasm_path_options.depth], rax    ; (depth and reserved0: no
                                                                    ; HTTPASM_PATH_DEPTH here)
    times -(httpasm_path_options.reserved0 != httpasm_path_options.depth + 4) db 0
    ; (7a) revocation: with the configuration's CRL store - (7c) or with stapling asked
    ; (HTTPASM_TLS_STATUS_REQUEST: the CRLs may then be none) - each path's certificates judged
    ; under its flags, by the CRLs and the peer's stapled responses (the block lives in this
    ; frame for the search's length)
    mov     [rsp + VP_OPTIONS + httpasm_path_options.revocation], rax
    mov     rcx, [r12 + httpasm_tls13_server_config.crls]
    test    rcx, rcx
    jnz     .revocation
    test    dword [r12 + httpasm_tls13_server_config.flags], HTTPASM_TLS_STATUS_REQUEST
    jz      .work
.revocation:
    mov     [rsp + VP_REVOCATION + httpasm_revocation.crls], rcx
    mov     ecx, [r12 + httpasm_tls13_server_config.revocation]
    mov     [rsp + VP_REVOCATION + httpasm_revocation.flags], ecx
    mov     [rsp + VP_REVOCATION + httpasm_revocation.reserved0], eax
    ; the OCSP fields and the reserved qwords: the six qwords from .ocsp to the block's end,
    ; zero (the assertion keeps the stores covering them exactly) - then (7c) the staples the
    ; walk kept, when there are any (a count of none leaves the arrays unnamed: 7b's rule)
    times -(httpasm_revocation.ocsp + 48 != httpasm_revocation_size) db 0
%assign k 0
%rep 6
    mov     [rsp + VP_REVOCATION + httpasm_revocation.ocsp + k], rax
%assign k k + 8
%endrep
    movzx   ecx, byte [r13 + VS_STAPLES]
    test    ecx, ecx
    jz      .unstapled
    mov     [rsp + VP_REVOCATION + httpasm_revocation.ocsp_count], rcx
    mov     edx, [r13 + VS_MAX]
    shl     rdx, 4
    lea     rcx, [r13 + VS_CERTS + rdx]     ; the staples' pointers, after the certificates'
    mov     [rsp + VP_REVOCATION + httpasm_revocation.ocsp], rcx    ; arrays
    shr     rdx, 1                          ; (8 VS_MAX: one array's octets)
    add     rcx, rdx                        ; their lengths
    mov     [rsp + VP_REVOCATION + httpasm_revocation.ocsp_lengths], rcx
.unstapled:
    lea     rcx, [rsp + VP_REVOCATION]
    mov     [rsp + VP_OPTIONS + httpasm_path_options.revocation], rcx
.work:
    ; the work room after the arrays (the certificates' and, 7c, the staples': 32 octets an
    ; entry): httpasm_chain_work(VS_MAX) octets, or (7d3) the configuration's verify_room when
    ; larger - what the room was sized by
    mov     edi, [r13 + VS_MAX]
    mov     rsi, r12
    call    ha_tls_search_room
    mov     [rsp + VP_ARGS + 8], rax
    mov     eax, [r13 + VS_MAX]
    shl     rax, 5
    lea     r15, [r13 + VS_CERTS + rax]
    mov     [rsp + VP_ARGS], r15
    mov     rax, [r12 + httpasm_tls13_server_config.verify]
    test    rax, rax
    jnz     .hook
    ; httpasm_chain_verify(result, store, certificates, lengths, count, options, work, size)
    lea     rdi, [r13 + VS_RESULT]
    mov     rsi, [r12 + httpasm_tls13_server_config.trust]
    lea     rdx, [r13 + VS_CERTS]
    mov     ecx, [r13 + VS_MAX]
    lea     rcx, [rdx + rcx * 8]
    mov     r8, r14
    lea     r9, [rsp + VP_OPTIONS]
    call    httpasm_chain_verify
    jmp     .searched
.hook:
    ; (7d3) the configuration's own search, httpasm_chain_verify's contract with its context first:
    ; (context, result, store, certificates, lengths, count, options, work, size) - the last three
    ; pushed below the frame (each memory operand read before its push moves rsp), over 8 octets
    ; of padding: rsp 16-aligned at the call, as the frame leaves it
    sub     rsp, 8
    push    qword [rsp + 8 + VP_ARGS + 8]   ; work_size
    push    qword [rsp + 16 + VP_ARGS]      ; work
    lea     rcx, [rsp + 24 + VP_OPTIONS]
    push    rcx                             ; options
    mov     rdi, [r12 + httpasm_tls13_server_config.verify_context]
    lea     rsi, [r13 + VS_RESULT]
    mov     rdx, [r12 + httpasm_tls13_server_config.trust]
    lea     rcx, [r13 + VS_CERTS]
    mov     r8d, [r13 + VS_MAX]
    lea     r8, [rcx + r8 * 8]
    mov     r9, r14
    call    rax
    add     rsp, 32
.searched:
    test    eax, eax
    jz      .valid
    cmp     eax, -1
    jne     .internal                       ; (-2: never from httpasm_chain_verify - the room and
                                            ; the arguments are this file's own, the policies
                                            ; judged at init; 7d3: a configuration's search's -2,
                                            ; or any answer it has no business giving, is its own
                                            ; failure - an online object out of memory, say - and
                                            ; ends the handshake internal_error, never a verdict)
    ; no valid path: the alert for its reason - (7c) the end entity's status undetermined where
    ; its entry stapled a response means that response was not satisfactory (RFC 6066 8: abort
    ; with bad_certificate_status_response); a CA's undetermined status - stapled or not - or
    ; an unstapled end entity's is the table's certificate_unknown (6066's alert concerns the
    ; response the server sends for its own certificate)
    mov     eax, [r13 + VS_RESULT + httpasm_chain_result.path + httpasm_path_result.error]
    cmp     eax, HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN
    ja      .internal                       ; (an error this table does not know - never from
                                            ; httpasm_chain_verify; a configuration's search's,
                                            ; 7d3, negative ones among them: internal_error)
    jb      .alert
    test    byte [rbx + httpasm_tls13_connection.staple], TS_PEER_LEAF
    jz      .alert
    cmp     dword [r13 + VS_RESULT + httpasm_chain_result.path + httpasm_path_result.index], 0
    je      .unsatisfactory                 ; (index 0: the received list's end entity)
.alert:
    lea     rcx, [vp_alerts]
    movzx   eax, byte [rcx + rax]
    neg     eax
    jmp     .out
.unsatisfactory:
    mov     eax, -HTTPASM_TLS_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE
    jmp     .out
.valid:
    ; the end entity's key must be one that may sign (RFC 9846 4.5.1.2: "the digitalSignature
    ; bit MUST be set if the Key Usage extension is present" - TLS 1.3 authenticates by its
    ; CertificateVerify): a keyUsage without it is a certificate for another purpose,
    ; unsupported_certificate as an extKeyUsage without the role's (OpenSSL's ssl purpose
    ; checks both, INVALID_PURPOSE)
    cmp     qword [r12 + httpasm_tls13_server_config.verify], 0
    jne     .own_reading                    ; (7d3) a configuration's search: its room is its own
    mov     rdi, r15
    call    ha_chain_leaf                   ; -> rax = the end entity's extensions, as read
    mov     rdi, rax
.usage:
    test    dword [rdi + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .verified
    test    dword [rdi + httpasm_x509_extensions.key_usage], 1  ; digitalSignature (bit 0)
    mov     eax, -HTTPASM_TLS_ALERT_UNSUPPORTED_CERTIFICATE
    jz      .out
    ; (a client's name was judged before the search: .named)
.verified:
    ; (7c) the peer's leaf stapled a response (TS_PEER_LEAF: the staples' first): RFC 6066 8's
    ; "satisfactory" - it must be the response whose word the end entity's status took (the
    ; path result's ocsp, 0); one that does not read, is not authentic or current, speaks of
    ; another certificate, says unknown (-1), or is outranked by another entry's (1 on) is
    ; bad_certificate_status_response, whatever the CRLs said. An end entity whose status was
    ; not asked (-2: exempt - RFC 9608 4 - or the anchor's own certificate) leaves its staple
    ; nobody's question.
    test    byte [rbx + httpasm_tls13_connection.staple], TS_PEER_LEAF
    jz      .satisfied
    mov     eax, [r13 + VS_RESULT + httpasm_chain_result.path + httpasm_path_result.ocsp]
    test    eax, eax
    jz      .satisfied                      ; its word taken
    cmp     eax, -2
    jne     .unsatisfactory                 ; judged, and not by it
.satisfied:
    ; ---- (8b) Certificate Transparency: with the configuration's logs, the end entity's SCTs
    ; judged now - its path valid, its staple satisfactory (RFC 6962 3: "TLS clients MUST reject
    ; certificates that do not have a valid SCT for the end-entity certificate"; 3.3's three
    ; sources, 3.3-p10's "all three mechanisms")
    cmp     qword [r12 + httpasm_tls13_server_config.ct_logs], 0
    je      .ct_done
    ; the end entity read: a client's was, for its name (VP_CERT); a server's is now - the
    ; staple's single response is found by its serial (httpasm_ct_check reads it again itself)
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     .ct_leaf_read
    lea     rdi, [rsp + VP_CERT]
    mov     rsi, [r13 + VS_CERTS]           ; certificates[0]
    mov     eax, [r13 + VS_MAX]
    mov     rdx, [r13 + VS_CERTS + rax * 8] ; lengths[0] (the lengths follow the VS_MAX pointers)
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .unread                         ; (never: the path holds it)
.ct_leaf_read:
    ; the issuer's key, for the precertificate's entry: the path's - the certificate after the end
    ; entity in its order (a received one, read for its key), or the anchor when the path is the
    ; end entity alone. Both are the search's answer: checked first, the order inside the work
    ; room with an index among the received certificates, the anchor among the store's anchors -
    ; a configuration's own search (7d3) fills them, and an issuer it fetched names an index past
    ; the peer's list. Without a key the certificate's own SCTs answer SIGNATURE: the judgment
    ; fails closed, never on a pointer it cannot vouch for
    xor     eax, eax
    mov     [rsp + VP_CT + httpasm_ct_input.issuer_key], rax
    mov     [rsp + VP_CT + httpasm_ct_input.issuer_key_length], rax
    mov     eax, [r13 + VS_RESULT + httpasm_chain_result.length]
    cmp     eax, 1
    jb      .ct_input                       ; (never on a valid path: one certificate at least)
    je      .ct_anchor
    mov     rcx, [r13 + VS_RESULT + httpasm_chain_result.order]
    mov     rdx, rcx
    sub     rdx, r15                        ; its offset in the work room
    jb      .ct_input                       ; (below the room)
    mov     rax, [rsp + VP_ARGS + 8]        ; the room's octets
    sub     rax, 8
    jb      .ct_input
    cmp     rdx, rax
    ja      .ct_input                       ; (no two indices before the room's end)
    mov     eax, [rcx + 4]                  ; order[1]: the end entity's issuer
    cmp     rax, r14
    jae     .ct_input                       ; a certificate the search found, not the peer's
    lea     rdi, [rsp + VP_ISSUER]
    mov     rsi, [r13 + VS_CERTS + rax * 8]
    mov     edx, [r13 + VS_MAX]
    lea     rdx, [r13 + VS_CERTS + rdx * 8] ; the lengths
    mov     rdx, [rdx + rax * 8]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .ct_input                       ; (never: the path holds it)
    lea     rcx, [rsp + VP_ISSUER]
    jmp     .ct_issuer_key
.ct_anchor:
    ; the anchor: within the store's anchors - [top - count x their size, top), on a boundary
    mov     rcx, [r13 + VS_RESULT + httpasm_chain_result.anchor]
    mov     r8, [r12 + httpasm_tls13_server_config.trust]
    mov     rax, [r8 + httpasm_trust_store.top]
    sub     rax, rcx                        ; top - anchor
    jbe     .ct_input                       ; (at or above the top)
    mov     edx, [r8 + httpasm_trust_store.count]
    imul    rdx, rdx, httpasm_trust_anchor_size
    cmp     rax, rdx
    ja      .ct_input                       ; (below the last anchor)
    xor     edx, edx
    mov     r9d, httpasm_trust_anchor_size
    div     r9
    test    rdx, rdx
    jnz     .ct_input                       ; (inside an anchor, not at one)
    add     rcx, httpasm_trust_anchor.certificate   ; its parts, read when it was added
.ct_issuer_key:
    mov     rax, [rcx + httpasm_certificate.spki]
    mov     [rsp + VP_CT + httpasm_ct_input.issuer_key], rax
    mov     rax, [rcx + httpasm_certificate.spki_length]
    mov     [rsp + VP_CT + httpasm_ct_input.issuer_key_length], rax
.ct_input:
    ; the rest of the input: the end entity's DER, its entry's SCT list (the TLS extension: xc_sct
    ; checked its shape), the validation's time; the staple's list below
    mov     rax, [r13 + VS_CERTS]
    mov     [rsp + VP_CT + httpasm_ct_input.certificate], rax
    mov     eax, [r13 + VS_MAX]
    mov     rax, [r13 + VS_CERTS + rax * 8]
    mov     [rsp + VP_CT + httpasm_ct_input.certificate_length], rax
    mov     rax, [r13 + VS_SCT]
    mov     [rsp + VP_CT + httpasm_ct_input.tls], rax
    mov     rax, [r13 + VS_SCT_LENGTH]
    mov     [rsp + VP_CT + httpasm_ct_input.tls_length], rax
    xor     eax, eax
    mov     [rsp + VP_CT + httpasm_ct_input.ocsp], rax
    mov     [rsp + VP_CT + httpasm_ct_input.ocsp_length], rax
    mov     [rsp + VP_CT + httpasm_ct_input.reserved], rax
    mov     rax, [rsp + VP_OPTIONS + httpasm_path_options.time]
    mov     [rsp + VP_CT + httpasm_ct_input.time], rax
    ; the staple's list: the leaf's entry's response (the staples' first), its single response
    ; about the end entity (ha_ct_staple_list: by serial and the issuer key's hash - so a key is
    ; needed); the SCTs in it are the logs' word, which httpasm_ct_check verifies
    test    byte [rbx + httpasm_tls13_connection.staple], TS_PEER_LEAF
    jz      .ct_check
    cmp     qword [rsp + VP_CT + httpasm_ct_input.issuer_key], 0
    je      .ct_check
    mov     eax, [r13 + VS_MAX]
    shl     rax, 3                          ; (one array's octets)
    mov     rdi, [r13 + VS_CERTS + rax * 2] ; the staples' pointers: the leaf's the first
    lea     rcx, [rax + rax * 2]
    mov     rsi, [r13 + VS_CERTS + rcx]     ; their lengths
    lea     rdx, [rsp + VP_CERT]            ; the end entity, read
    mov     rcx, [rsp + VP_CT + httpasm_ct_input.issuer_key]
    mov     r8, [rsp + VP_CT + httpasm_ct_input.issuer_key_length]
    call    ha_ct_staple_list               ; -> rax, rdx: the list (0: none)
    mov     [rsp + VP_CT + httpasm_ct_input.ocsp], rax
    mov     [rsp + VP_CT + httpasm_ct_input.ocsp_length], rdx
.ct_check:
    ; httpasm_ct_check(result, input, logs, count, policy), the result kept in the room
    ; (httpasm_tls13_peer_ct's): 0 compliant; -1 not - certificate_unknown, or recorded under
    ; HTTPASM_TLS_CT_SOFT
    lea     rdi, [r13 + VS_CT]
    lea     rsi, [rsp + VP_CT]
    mov     rdx, [r12 + httpasm_tls13_server_config.ct_logs]
    mov     rcx, [r12 + httpasm_tls13_server_config.ct_log_count]
    mov     r8, [r12 + httpasm_tls13_server_config.ct_policy]
    call    httpasm_ct_check
    cmp     eax, -2
    je      .internal                       ; (never: the end entity reads, the time is the
                                            ; clock's, the policy's reserved field init checked)
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_JUDGED
    test    eax, eax
    jnz     .ct_failed
    or      byte [rbx + httpasm_tls13_connection.staple], TS_CT_COMPLIANT  ; (what a session or
    jmp     .ct_done                                                    ; ticket records: TICKET_CT)
.ct_failed:
    test    dword [r12 + httpasm_tls13_server_config.flags], HTTPASM_TLS_CT_SOFT
    jnz     .ct_done                        ; recorded: the handshake goes on
    mov     eax, -HTTPASM_TLS_ALERT_CERTIFICATE_UNKNOWN
    jmp     .out
.ct_done:
    mov     byte [rbx + httpasm_tls13_connection.verified], 1
    xor     eax, eax
    jmp     .out
.own_reading:
    ; (7d3) a configuration's search answered 0: the end entity's extensions are the engine's own
    ; reading, never the search's room - httpasm_chain_verify's layout there (ha_chain_leaf's slot)
    ; is nothing httpasm_chain_verify_fn promises, and a search that judged another way (or a
    ; careless one) would hand the engine a stale or forged pointer. A client's were read for its
    ; name before the search (VP_EXT: the search's stack arguments went below the frame); a
    ; server's are read now, one certificate's read on this path alone - an end entity that does
    ; not read is bad_certificate, as the search's MALFORMED would have been
    lea     rdi, [rsp + VP_EXT]
    test    dword [rbx + httpasm_tls13_connection.flags], TF_CLIENT
    jnz     .usage
    lea     rdi, [rsp + VP_CERT]
    mov     rsi, [r13 + VS_CERTS]           ; certificates[0]
    mov     eax, [r13 + VS_MAX]
    mov     rdx, [r13 + VS_CERTS + rax * 8] ; lengths[0] (the lengths follow the VS_MAX pointers)
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .unread                         ; (never: ha_tls_peer_leaf read these octets)
    lea     rdi, [rsp + VP_EXT]
    lea     rsi, [rsp + VP_CERT]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .unread                         ; (a server reads them first here)
    lea     rdi, [rsp + VP_EXT]
    jmp     .usage
.unread:
    ; (6g) the end entity does not read (or its extensions break the profile): no path could
    ; hold it - bad_certificate, as the search's MALFORMED answers
    mov     eax, -HTTPASM_TLS_ALERT_BAD_CERTIFICATE
    jmp     .out
.internal:
    mov     eax, -HTTPASM_TLS_ALERT_INTERNAL_ERROR
.out:
    add     rsp, VP_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_peer_verified(const httpasm_tls13_connection *c, httpasm_chain_result *result)
;   Whether the engine validated the peer's chain (6f): 0 (no store, nothing validated yet, a
;   client that declined, a validation that failed), 1 (validated here: *result the last
;   validation's answer, its pointers into the connection's room), 2 (resumed from a session or
;   ticket whose full handshake the engine validated: *result zeroed). result may be NULL. A
;   leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_tls13_peer_verified:function (httpasm_tls13_peer_verified.end - httpasm_tls13_peer_verified)
align 16
httpasm_tls13_peer_verified:
    movzx   eax, byte [rdi + httpasm_tls13_connection.verified]
    test    rsi, rsi
    jz      .done
    xor     edx, edx                        ; (zeros, unless there is a result to copy)
    cmp     eax, 1
    jne     .zeros
    mov     rcx, [rdi + httpasm_tls13_connection.verify]
    add     rcx, VS_RESULT                  ; (1 is set only after a validation in the room)
%assign k 0
%rep 8                                      ; (httpasm_chain_result_size / 8: a literal, since the
                                            ; coverage build preprocesses alone; asserted below)
    mov     rdx, [rcx + k]
    mov     [rsi + k], rdx
%assign k k + 8
%endrep
    ret
.zeros:
%assign k 0
%rep 8
    mov     [rsi + k], rdx
%assign k k + 8
%endrep
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_peer_ct(const httpasm_tls13_connection *c, httpasm_ct_result *result)
;   (8b) The Certificate Transparency verdict on the peer's chain: 1 when the connection's last
;   validation judged its SCTs (TS_CT_JUDGED - compliant or not: a handshake their failure ended
;   answers 1 too, its result saying why), *result the room's VS_CT; 2 when the connection resumed
;   (verified 2) a session or ticket whose SCTs the engine judged compliant (its flags'
;   HTTPASM_TLS_TICKET_CT) with ct_logs in its configuration - nothing judged here: *result
;   zeroed; else 0, *result zeroed. result may be NULL. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_tls13_peer_ct:function (httpasm_tls13_peer_ct.end - httpasm_tls13_peer_ct)
align 16
httpasm_tls13_peer_ct:
    xor     eax, eax
    xor     edx, edx                        ; (zeros, unless there is a result to copy)
    test    byte [rdi + httpasm_tls13_connection.staple], TS_CT_JUDGED
    jnz     .judged                         ; (set only in a validation: the room exists)
    cmp     byte [rdi + httpasm_tls13_connection.verified], 2
    jne     .zeros
    test    byte [rdi + httpasm_tls13_connection.resumed_flags], HTTPASM_TLS_TICKET_CT
    jz      .zeros                          ; (resumed, its SCTs never judged compliant)
    mov     rcx, [rdi + httpasm_tls13_connection.config]
    cmp     qword [rcx + httpasm_tls13_server_config.ct_logs], 0
    je      .zeros
    mov     eax, 2                          ; resumed: judged compliant behind it
    jmp     .zeros
.judged:
    mov     eax, 1
    test    rsi, rsi
    jz      .done
    mov     rcx, [rdi + httpasm_tls13_connection.verify]
    add     rcx, VS_CT
%assign k 0
%rep 11                                     ; (httpasm_ct_result_size / 8: a literal, since the
                                            ; coverage build preprocesses alone; asserted below)
    mov     rdx, [rcx + k]
    mov     [rsi + k], rdx
%assign k k + 8
%endrep
    ret
.zeros:
    test    rsi, rsi
    jz      .done
%assign k 0
%rep 11
    mov     [rsi + k], rdx
%assign k k + 8
%endrep
.done:
    ret
.end:
    times -(httpasm_ct_result_size != 88) db 0      ; (eleven qwords)
