; =============================================================================
; asn1/ct.asm - Certificate Transparency (M3 step 8a: RFC 6962; RFC 9162's version 2 read): the
; Signed Certificate Timestamps a server's certificate comes with, read and judged against the logs
; a client trusts and a policy (httpasm.h's "Certificate Transparency" section has the contract).
;
; Reading: a SignedCertificateTimestampList (6962 3.3) and a TransItemList (9162 6.3) are one TLS
; encoding - a 2-octet length, then items of 2-octet lengths - and one walk reads both: an item's
; first octet 0 is a v1 SCT's version; 0x01 0x02 and 0x01 0x03 are the TransItem types
; x509_sct_v2 and precert_sct_v2; anything else is an item of another kind, passed over (an
; inclusion proof, a tree head, a version to come: 6962 3.3 lists items one by one so that a
; reader can skip what it does not know).
;
; Judging one SCT: its log (a v1 SCT by its 32-octet id - SHA-256 of the log's key, made at
; httpasm_ct_log_init - a v2 one by its LogID, the log's OID contents), then what is cheap - the
; algorithm, the timestamp against the time judged at (6962 5.2: a timestamp in the future MUST be
; rejected), the log's state and the notAfter interval it accepts - and last the signature, by the
; log's key over the entry the SCT stands for. The entry is never built: its octets are parts
; (tls/engine.inc's HA_PART) fed to tls/sign.asm's ha_tls_verify_parts, which hashes them one by
; one for ECDSA and RSA and hands them to EdDSA's parts entry - the certificate's own octets are
; parts as they lie, and only the few octets around them (the entry's head, the re-encoded lengths,
; the extensions' length) are written, into the frame:
;   v1 x509_entry (6962 3.2): 00 00, timestamp, 00 00, the certificate as an ASN.1Cert (3-octet
;     length), the SCT's CtExtensions (2-octet length);
;   v1 precert_entry: 00 00, timestamp, 00 01, SHA-256 of the issuer's SubjectPublicKeyInfo, the
;     precertificate's TBSCertificate (3-octet length), the CtExtensions;
;   v2 (9162 4.7): the TransItem type x509_entry_v2 (01 00) or precert_entry_v2 (01 01), then a
;     TimestampedCertificateEntryDataV2 - timestamp, issuer_key_hash (1-octet length, 32), the
;     TBSCertificate (3-octet length: the certificate's own, or the precertificate's), the
;     sct_extensions (2-octet length).
; A precertificate's TBSCertificate is the certificate's without one extension - 6962's SCT list
; (1.3.6.1.4.1.11129.2.4.2) for v1, 9162's Transparency Information (1.3.101.75) for v2 - re-encoded
; around the gap: the parts are the TBSCertificate's fields before its [3], the Extensions before
; and after the one left out, and new DER lengths for the TBSCertificate, the [3] and the
; Extensions SEQUENCE (the [3] dropped whole when that extension was the only one, as no
; Extensions may be empty). The certificate was read whole by httpasm_certificate_read (DER: every
; length minimal and inside its element; the [3] the TBSCertificate's last field), so the walk here
; trusts those lengths.
;
; Everything here is public (certificates, logs, timestamps): nothing is constant time, nothing is
; wiped, nothing allocates.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "tls/engine.inc"                   ; HA_PART, VJ_*: tls/sign.asm's verification job

extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_public_key_read              ; asn1/x509.asm
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern ha_tls_verify_parts                  ; tls/sign.asm
extern httpasm_ocsp_response_read           ; asn1/ocsp.asm (8b: ha_ct_staple_list's)
extern httpasm_ocsp_cursor_init
extern httpasm_ocsp_next
extern ha_ocsp_digest
extern ha_key_bits

CT_TLS_MAX          equ (1 << 24) - 1       ; an opaque<1..2^24-1>'s most: a certificate past it
                                            ; cannot be an ASN.1Cert or a TBSCertificate of an entry
CT_TIME_MAX         equ 9223372036854775    ; the latest second whose milliseconds fit an int64
                                            ; ((2^63 - 1) / 1000): a time or a retirement past it -
                                            ; or before 1970 - would wrap in the unsigned
                                            ; comparisons with an SCT's timestamp, and fail open

; The judgment's context: what every SCT of one certificate is judged with (in the caller's frame).
struc ctx
    .input:         resq 1                  ; the httpasm_ct_input
    .logs:          resq 1                  ; the caller's logs
    .count:         resq 1                  ; their count
    .time_ms:       resq 1                  ; input->time in milliseconds: no SCT stamped after it
    .hashed:        resd 1                  ; 1 once .issuer_hash holds SHA-256 of the issuer's key
    .reserved:      resd 1
    .issuer_hash:   resb 32
    .cert:          resb httpasm_certificate_size   ; the end entity, read
endstruc
CTX_SIZE            equ (ctx_size + 15) & -16

; A TBSCertificate's layout without one extension (ct_tbs_layout's), in ct_judge's frame.
struc tl
    .content:       resq 1                  ; the TBSCertificate's contents (past its header)
    .a3:            resq 1                  ; its [3] (the fields before it run .content to here)
    .seq:           resq 1                  ; the Extensions SEQUENCE's contents
    .cut:           resq 1                  ; the extension left out: its element's first octet
    .cut_end:       resq 1                  ;   and the octet past it
    .seq_end:       resq 1                  ; the Extensions' end (the TBSCertificate's too)
    .tbs_length:    resq 1                  ; the new TBSCertificate's contents' octets
    .a3_length:     resq 1                  ; the new [3]'s contents' octets (0: no [3] at all)
    .seq_length:    resq 1                  ; the new Extensions' contents' octets
endstruc

section .rodata
; 6962 3.3's SCT list extension (1.3.6.1.4.1.11129.2.4.2) and 9162 7.1.2's Transparency
; Information (1.3.101.75), each as DER writes the extnID: tag, length, contents
ct_oid_sct_list:        db 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02
CT_OID_SCT_LIST         equ $ - ct_oid_sct_list
ct_oid_transparency:    db 0x06, 0x03, 0x2B, 0x65, 0x4B
CT_OID_TRANSPARENCY     equ $ - ct_oid_transparency

section .text

; -----------------------------------------------------------------------------
; int httpasm_sct_list_init(httpasm_sct_cursor *cursor, const uint8_t *list, size_t length)
;   A walk over a SignedCertificateTimestampList or a TransItemList: its 2-octet length must be the
;   octets after it exactly, one at least (both lists are <1..2^16-1>) -> eax 0, cursor at the
;   first item; -1 otherwise (cursor untouched). A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global httpasm_sct_list_init:function (httpasm_sct_list_init.end - httpasm_sct_list_init)
align 16
httpasm_sct_list_init:
    mov     eax, -1
    cmp     rdx, 3
    jb      .out                            ; (no length, or no item after it)
    movzx   ecx, word [rsi]
    xchg    cl, ch                          ; the list's octets (big-endian)
    add     rcx, 2
    cmp     rcx, rdx
    jne     .out                            ; (a length past 2^16 + 1 never equals the 16 bits)
    lea     rax, [rsi + 2]
    mov     [rdi + httpasm_sct_cursor.next], rax
    add     rsi, rdx
    mov     [rdi + httpasm_sct_cursor.end], rsi
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_sct_next(httpasm_sct_cursor *cursor, httpasm_sct *sct)
;   The list's next item -> eax 1 with sct filled (an SCT, v1 or v2), 0 at the end, 2 for an item
;   of another kind (passed over), -1 for a malformed item (the cursor stays on it: every later
;   call -1). sct is written only for a 1. Each field is read against the item's own end, and an
;   item's fields must end exactly where it does. A leaf: clobbers rax, rcx, rdx, r8-r11.
; -----------------------------------------------------------------------------
global httpasm_sct_next:function (httpasm_sct_next.end - httpasm_sct_next)
align 16
httpasm_sct_next:
    mov     r8, [rdi + httpasm_sct_cursor.next]
    mov     r9, [rdi + httpasm_sct_cursor.end]
    xor     eax, eax
    cmp     r8, r9
    jae     .out                            ; the list's end
    mov     rax, r9
    sub     rax, r8                         ; octets left in the list
    cmp     rax, 2
    jb      .bad
    movzx   ecx, word [r8]
    xchg    cl, ch                          ; the item's octets
    test    ecx, ecx
    jz      .bad                            ; (SerializedSCT and SerializedTransItem are <1..2^16-1>)
    sub     rax, 2
    cmp     rcx, rax
    ja      .bad                            ; past the list
    add     r8, 2                           ; the item
    lea     r9, [r8 + rcx]                  ; its end
    movzx   eax, byte [r8]
    test    eax, eax
    jz      .v1
    cmp     eax, 1
    jne     .other                          ; (reserved, experimental, private: not ours to read)
    cmp     ecx, 2
    jb      .other                          ; (a lone 01: no type to read - not ours either)
    movzx   eax, byte [r8 + 1]
    cmp     eax, 2
    je      .v2                             ; x509_sct_v2
    cmp     eax, 3
    je      .v2                             ; precert_sct_v2
.other:
    mov     [rdi + httpasm_sct_cursor.next], r9
    mov     eax, 2
    ret
.v1:
    ; version (0), log_id[32], timestamp (8), extensions<0..2^16-1>, the digitally-signed's
    ; algorithm (2) and signature<0..2^16-1>: 47 octets at least. Every length is checked before
    ; anything is written: a malformed item leaves sct as it was (written only for a 1)
    cmp     ecx, 47
    jb      .bad
    movzx   eax, word [r8 + 41]
    xchg    al, ah                          ; the extensions' octets
    lea     r10, [r8 + 43]                  ; their first
    lea     r11, [r10 + rax + 4]            ; past them, the algorithm and the signature's length
    cmp     r11, r9
    ja      .bad
    movzx   edx, word [r11 - 2]
    xchg    dl, dh                          ; the signature's octets
    lea     rcx, [r11 + rdx]
    cmp     rcx, r9
    jne     .bad                            ; past the item, or octets after the signature
    ; read: the fields written now
    mov     [rsi + httpasm_sct.extensions], r10
    mov     [rsi + httpasm_sct.extensions_length], ax
    mov     [rsi + httpasm_sct.signature], r11
    mov     [rsi + httpasm_sct.signature_length], dx
    movzx   edx, word [r11 - 4]
    xchg    dl, dh
    mov     [rsi + httpasm_sct.algorithm], dx       ; hash << 8 | signature, as the wire has it
    lea     rax, [r8 + 1]
    mov     [rsi + httpasm_sct.log_id], rax
    mov     word [rsi + httpasm_sct.log_id_length], 32
    mov     rax, [r8 + 33]
    bswap   rax
    mov     [rsi + httpasm_sct.timestamp], rax
    mov     byte [rsi + httpasm_sct.version], HTTPASM_SCT_V1
    mov     byte [rsi + httpasm_sct.precert], 0
    jmp     .read
.v2:
    ; the type (2), LogID<2..127> (1-octet length), timestamp (8), sct_extensions<0..2^16-1>,
    ; signature<1..2^16-1> - every length checked before anything is written, as for v1 (eax: the
    ; type's second octet, 2 or 3)
    lea     r10, [r8 + 2]
    cmp     r10, r9
    jae     .bad                            ; (no LogID's length)
    movzx   ecx, byte [r10]
    cmp     ecx, 2
    jb      .bad
    cmp     ecx, 127
    ja      .bad
    lea     r10, [r10 + rcx + 1]            ; the timestamp
    lea     r11, [r10 + 12]                 ; past it, the extensions' length and the signature's
    cmp     r11, r9
    ja      .bad
    movzx   edx, word [r10 + 8]
    xchg    dl, dh                          ; the extensions' octets
    add     r11, rdx                        ; past them too
    cmp     r11, r9
    ja      .bad
    movzx   ecx, word [r11 - 2]
    xchg    cl, ch                          ; the signature's octets
    test    ecx, ecx
    jz      .bad                            ; (signature<1..2^16-1>)
    add     rcx, r11
    cmp     rcx, r9
    jne     .bad                            ; past the item, or octets after the signature
    ; read: the fields written now
    sub     eax, 2
    mov     [rsi + httpasm_sct.precert], al         ; 1 for 0x0103, 0 for 0x0102
    sub     rcx, r11
    mov     [rsi + httpasm_sct.signature], r11
    mov     [rsi + httpasm_sct.signature_length], cx
    lea     rax, [r10 + 10]
    mov     [rsi + httpasm_sct.extensions], rax
    mov     [rsi + httpasm_sct.extensions_length], dx
    mov     rax, [r10]
    bswap   rax
    mov     [rsi + httpasm_sct.timestamp], rax
    lea     rax, [r8 + 3]
    mov     [rsi + httpasm_sct.log_id], rax
    movzx   eax, byte [r8 + 2]
    mov     [rsi + httpasm_sct.log_id_length], ax
    mov     word [rsi + httpasm_sct.algorithm], 0
    mov     byte [rsi + httpasm_sct.version], HTTPASM_SCT_V2
.read:
    xor     eax, eax
    mov     [rsi + httpasm_sct.reserved], eax
    mov     [rsi + httpasm_sct.reserved + 2], eax
    mov     [rdi + httpasm_sct_cursor.next], r9
    mov     eax, 1
    ret
.bad:
    mov     eax, -1
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_ct_log_init(httpasm_ct_log *log)
;   The key read (httpasm_public_key_read) and checked for the log's version - v1 (oid NULL):
;   P-256, or rsaEncryption of 2,048 bits or more (6962 2.1.4); v2: P-256 or Ed25519 - and hashed
;   into .id -> eax 0; -1 for a key that does not read or is not one of those, an oid of a length
;   out of 2..127 (or a length without an oid), a state past REJECTED, a state_since before 1970 or
;   past CT_TIME_MAX, or an interval whose until is not past its from (0 and 0 aside). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_ct_log_init:function (httpasm_ct_log_init.end - httpasm_ct_log_init)
align 16
httpasm_ct_log_init:
    push    rbx                             ; (one push: rsp 16-aligned at the calls)
    mov     rbx, rdi
    cmp     dword [rbx + httpasm_ct_log.state], HTTPASM_CT_LOG_REJECTED
    ja      .bad
    ; state_since in [0, CT_TIME_MAX]: ct_judge compares a timestamp with its milliseconds unsigned,
    ; so a retirement before 1970 (or one whose milliseconds overflow) would let every SCT count
    mov     rax, [rbx + httpasm_ct_log.state_since]
    mov     rcx, CT_TIME_MAX
    cmp     rax, rcx
    ja      .bad                            ; (unsigned: a negative one is above it too)
    mov     rax, [rbx + httpasm_ct_log.accepts_from]
    mov     rcx, [rbx + httpasm_ct_log.accepts_until]
    mov     rdx, rax
    or      rdx, rcx
    jz      .any
    cmp     rcx, rax
    jle     .bad                            ; [from, until) must hold a moment
.any:
    mov     rax, [rbx + httpasm_ct_log.oid]
    mov     rcx, [rbx + httpasm_ct_log.oid_length]
    test    rax, rax
    jnz     .v2_oid
    test    rcx, rcx
    jnz     .bad                            ; a length without an oid
    jmp     .key
.v2_oid:
    sub     rcx, 2
    cmp     rcx, 125
    ja      .bad                            ; (2..127: LogID<2..127>)
.key:
    lea     rdi, [rbx + httpasm_ct_log.public_key]
    mov     rsi, [rbx + httpasm_ct_log.key]
    mov     rdx, [rbx + httpasm_ct_log.key_length]
    test    rsi, rsi
    jz      .bad
    call    httpasm_public_key_read         ; -> the kind, or -1
    cmp     eax, HTTPASM_KEY_P256
    je      .kind_ok
    cmp     qword [rbx + httpasm_ct_log.oid], 0
    jne     .v2_kind
    cmp     eax, HTTPASM_KEY_RSA
    jne     .bad
    cmp     dword [rbx + httpasm_ct_log.public_key + httpasm_public_key.bits], 2048
    jb      .bad
    jmp     .kind_ok
.v2_kind:
    cmp     eax, HTTPASM_KEY_ED25519
    jne     .bad
.kind_ok:
    mov     rdi, [rbx + httpasm_ct_log.key]
    mov     rsi, [rbx + httpasm_ct_log.key_length]
    lea     rdx, [rbx + httpasm_ct_log.id]
    call    httpasm_sha256
    xor     eax, eax
    pop     rbx
    ret
.bad:
    mov     eax, -1
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ct_find_log: rbx = a context, rdi = an SCT -> rax = the log of the context's logs it names (v1:
;   the first v1 log whose id is its log_id; v2: the first v2 log whose oid is its LogID, octet for
;   octet), or 0. A leaf: clobbers rax, rcx, rdx, rsi, r8-r10, xmm0-xmm3.
; -----------------------------------------------------------------------------
align 16
ct_find_log:
    mov     r8, [rbx + ctx.logs]
    mov     r9, [rbx + ctx.count]
    mov     rsi, [rdi + httpasm_sct.log_id]
    cmp     byte [rdi + httpasm_sct.version], HTTPASM_SCT_V1
    jne     .v2
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
.v1:
    test    r9, r9
    jz      .none
    cmp     qword [r8 + httpasm_ct_log.oid], 0
    jne     .v1_next                        ; (a v2 log: no v1 id)
    movdqu  xmm2, [r8 + httpasm_ct_log.id]
    movdqu  xmm3, [r8 + httpasm_ct_log.id + 16]
    pcmpeqb xmm2, xmm0
    pcmpeqb xmm3, xmm1
    pand    xmm2, xmm3
    pmovmskb eax, xmm2
    cmp     eax, 0xFFFF
    je      .found
.v1_next:
    add     r8, httpasm_ct_log_size
    dec     r9
    jmp     .v1
.v2:
    movzx   ecx, word [rdi + httpasm_sct.log_id_length]
.v2_log:
    test    r9, r9
    jz      .none
    mov     rdx, [r8 + httpasm_ct_log.oid]
    test    rdx, rdx
    jz      .v2_next                        ; (a v1 log)
    cmp     rcx, [r8 + httpasm_ct_log.oid_length]
    jne     .v2_next
    xor     eax, eax
.v2_octet:
    cmp     rax, rcx
    jae     .found
    movzx   r10d, byte [rsi + rax]
    cmp     r10b, [rdx + rax]
    jne     .v2_next
    inc     rax
    jmp     .v2_octet
.v2_next:
    add     r8, httpasm_ct_log_size
    dec     r9
    jmp     .v2_log
.found:
    mov     rax, r8
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; ct_der_length: rdi = where, rsi = a length below 2^24 -> its DER length octets written there
;   (short form below 128, else 81, 82 or 83 and the octets big-endian), rax = how many (1 to 4).
;   A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
ct_der_length:
    cmp     rsi, 0x80
    jae     .long
    mov     [rdi], sil
    mov     eax, 1
    ret
.long:
    cmp     rsi, 0x100
    jae     .two
    mov     byte [rdi], 0x81
    mov     [rdi + 1], sil
    mov     eax, 2
    ret
.two:
    cmp     rsi, 0x10000
    jae     .three
    mov     byte [rdi], 0x82
    mov     eax, esi
    xchg    al, ah
    mov     [rdi + 1], ax
    mov     eax, 3
    ret
.three:
    mov     byte [rdi], 0x83
    mov     eax, esi
    shr     eax, 16
    mov     [rdi + 1], al
    mov     eax, esi
    xchg    al, ah
    mov     [rdi + 2], ax
    mov     eax, 4
    ret

; ct_der_size: rax = a length below 2^24 -> rax = its DER length octets' count (1 to 4). A leaf:
;   clobbers rax, rcx.
align 16
ct_der_size:
    mov     rcx, rax
    mov     eax, 1
    cmp     rcx, 0x80
    jb      .out
    inc     eax
    cmp     rcx, 0x100
    jb      .out
    inc     eax
    cmp     rcx, 0x10000
    jb      .out
    inc     eax
.out:
    ret

; ct_der_header: rdi = an element of the certificate (read whole: DER, length below 2^24) -> rax =
;   its header's octets (tag and length), rdx = its contents' octets. A leaf: clobbers rax, rcx, rdx.
align 16
ct_der_header:
    movzx   edx, byte [rdi + 1]
    mov     eax, 2
    test    dl, dl
    jns     .out                            ; the short form: the octet is the length
    and     edx, 0x7F                       ; the long form: 1 to 3 octets follow (below 2^24)
    lea     eax, [rdx + 2]
    mov     ecx, edx
    xor     edx, edx
    lea     r10, [rdi + 2]
.octet:
    shl     edx, 8
    mov     dl, [r10]
    inc     r10
    dec     ecx
    jnz     .octet
.out:
    ret

; -----------------------------------------------------------------------------
; ct_tbs_layout: rbx = a context (its certificate read), rdi = a layout (tl), rsi = an extension's
;   OID as DER writes it (tag, length, contents), edx = its octets -> eax 1 and the layout filled
;   when the certificate's Extensions hold that extension (the precertificate's TBSCertificate is
;   the certificate's without it); 0 when they do not (the TBSCertificate as it is: nothing to
;   leave out). The certificate was read whole (DER), so every length here is its own and below
;   2^24 (httpasm_sct's callers refuse longer ones first). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ct_tbs_layout:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp                             ; (five pushes: rsp 16-aligned at the calls)
    mov     r12, rdi                        ; the layout
    mov     r13, rsi                        ; the OID
    mov     r14d, edx                       ; its octets
    mov     r15, [rbx + ctx.cert + httpasm_certificate.extensions]
    xor     eax, eax
    test    r15, r15
    jz      .out                            ; no Extensions: nothing to leave out
    ; the TBSCertificate's contents, and its [3]: right before the Extensions SEQUENCE (its whole
    ; encoding is the [3]'s contents) and the TBSCertificate's last field
    mov     rdi, [rbx + ctx.cert + httpasm_certificate.tbs]
    call    ct_der_header
    mov     rdi, [rbx + ctx.cert + httpasm_certificate.tbs]
    add     rax, rdi
    mov     [r12 + tl.content], rax
    mov     rax, [rbx + ctx.cert + httpasm_certificate.extensions_length]
    call    ct_der_size
    mov     rcx, r15
    sub     rcx, rax
    dec     rcx                             ; the [3]'s tag
    mov     [r12 + tl.a3], rcx
    mov     rdi, r15
    call    ct_der_header                   ; the SEQUENCE's header and contents
    lea     rcx, [r15 + rax]
    mov     [r12 + tl.seq], rcx
    add     rdx, rcx
    mov     [r12 + tl.seq_end], rdx
    ; each Extension { extnID, critical, extnValue }: the one whose extnID is the OID
    mov     rbp, rcx                        ; the element at hand
.element:
    xor     eax, eax
    cmp     rbp, [r12 + tl.seq_end]
    jae     .out                            ; not there
    mov     rdi, rbp
    call    ct_der_header
    lea     rsi, [rbp + rax]                ; its contents: the extnID first
    lea     rdi, [rsi + rdx]                ; the element's end
    mov     ecx, r14d
    xor     eax, eax
.octet:
    movzx   edx, byte [r13 + rax]
    cmp     dl, [rsi + rax]
    jne     .next
    inc     eax
    cmp     eax, ecx
    jb      .octet
    ; found: the gap, and the lengths around it
    mov     [r12 + tl.cut], rbp
    mov     [r12 + tl.cut_end], rdi
    sub     rdi, rbp                        ; the element's octets
    mov     rax, [r12 + tl.seq_end]
    sub     rax, [r12 + tl.seq]
    sub     rax, rdi                        ; the Extensions' contents left
    mov     [r12 + tl.seq_length], rax
    mov     rbp, [r12 + tl.a3]
    sub     rbp, [r12 + tl.content]         ; the fields before the [3]
    xor     ecx, ecx
    test    rax, rax
    jz      .lengths                        ; the only one: no [3] at all
    mov     rdi, rax
    call    ct_der_size
    lea     rcx, [rax + rdi + 1]            ; the [3]'s contents: the SEQUENCE's tag, length, contents
    mov     rax, rcx
    mov     rdi, rcx
    call    ct_der_size
    lea     rbp, [rbp + rax + 1]            ; and the [3]'s own tag and length
    add     rbp, rdi
    mov     rcx, rdi
.lengths:
    mov     [r12 + tl.a3_length], rcx
    mov     [r12 + tl.tbs_length], rbp
    mov     eax, 1
    jmp     .out
.next:
    mov     rbp, rdi
    jmp     .element
.out:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ct_issuer_hash: rbx = a context -> eax 0 with .issuer_hash SHA-256 of the input's issuer_key
;   (made once a context), -1 when the input has no issuer key. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
ct_issuer_hash:
    xor     eax, eax
    cmp     dword [rbx + ctx.hashed], 0
    jne     .out
    mov     rcx, [rbx + ctx.input]
    mov     rdi, [rcx + httpasm_ct_input.issuer_key]
    mov     rsi, [rcx + httpasm_ct_input.issuer_key_length]
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    sub     rsp, 8                          ; (rsp 16-aligned at the call)
    lea     rdx, [rbx + ctx.issuer_hash]
    call    httpasm_sha256
    add     rsp, 8
    mov     dword [rbx + ctx.hashed], 1
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; ct_judge: rbx = a context, rdi = an SCT, esi = its source (HTTPASM_SCT_EMBEDDED, _TLS, _OCSP),
;   rdx = where its log goes (or 0) -> eax = its verdict (HTTPASM_SCT_*), the log found (or 0)
;   stored first. The checks in the order of their cost: the log, the algorithm, the timestamp,
;   the log's state and interval, then the signature over the entry, as parts in this frame.
;   Clobbers the caller-saved registers.
; Frame: the entry's head, the re-encoded [3] and SEQUENCE headers, the extensions' length, the
;   parts, the verification job and the TBSCertificate's layout.
; -----------------------------------------------------------------------------
J_HEAD      equ 0                           ; the entry's first octets (60 at most)
J_MID       equ 64                          ; the [3]'s and the Extensions' new headers (10 at most)
J_TAIL      equ 80                          ; the extensions' 2-octet length
J_PARTS     equ 96                          ; the parts (8 at most: HA_PART each)
J_JOB       equ J_PARTS + 8 * HA_PART       ; the verification (VJ_SIZE)
J_TBS       equ (J_JOB + VJ_SIZE + 15) & -16 ; the TBSCertificate's layout (tl)
J_FRAME     equ (J_TBS + tl_size + 15) & -16 ; (five pushes + it: rsp 16-aligned at the calls)
    times -(J_FRAME % 16 != 0) db 0

align 16
ct_judge:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, J_FRAME
    mov     r12, rdi                        ; the SCT
    mov     r13d, esi                       ; its source
    mov     r14, rdx                        ; where its log goes
    call    ct_find_log                     ; (rdi: the SCT)
    test    r14, r14
    jz      .kept
    mov     [r14], rax
.kept:
    mov     r15, rax                        ; the log
    mov     eax, HTTPASM_SCT_UNKNOWN_LOG
    test    r15, r15
    jz      .out
    ; the scheme the log's key verifies it under: v1's SignatureAndHashAlgorithm - (4, 3) ECDSA
    ; with SHA-256, (4, 1) RSASSA-PKCS1-v1_5 with SHA-256, RFC 9963's code point for it; v2's the
    ; log's key (httpasm_ct_log_init takes P-256 and Ed25519 alone for a v2 log). A key of another
    ; kind than the scheme's fails the verification (ha_tls_verify_parts' illegal_parameter)
    mov     ebp, HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256
    cmp     byte [r12 + httpasm_sct.version], HTTPASM_SCT_V1
    jne     .v2_scheme
    movzx   eax, word [r12 + httpasm_sct.algorithm]
    cmp     eax, 0x0403
    je      .schemed
    mov     ebp, HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256_LEGACY
    cmp     eax, 0x0401
    je      .schemed
    mov     eax, HTTPASM_SCT_UNSUPPORTED
    jmp     .out
.v2_scheme:
    cmp     dword [r15 + httpasm_ct_log.public_key + httpasm_public_key.kind], HTTPASM_KEY_P256
    je      .schemed
    mov     ebp, HTTPASM_TLS_SCHEME_ED25519
.schemed:
    ; the timestamp: not after the time judged at (6962 5.2)
    mov     rax, [r12 + httpasm_sct.timestamp]
    mov     ecx, HTTPASM_SCT_FUTURE
    cmp     rax, [rbx + ctx.time_ms]
    ja      .verdict
    ; the log's state: pending and rejected never count; retired, before its retirement only
    mov     ecx, HTTPASM_SCT_LOG_STATE
    mov     edx, [r15 + httpasm_ct_log.state]
    cmp     edx, HTTPASM_CT_LOG_PENDING
    je      .verdict
    cmp     edx, HTTPASM_CT_LOG_REJECTED
    je      .verdict
    cmp     edx, HTTPASM_CT_LOG_RETIRED
    jne     .interval
    imul    rdx, [r15 + httpasm_ct_log.state_since], 1000
    cmp     rax, rdx
    jae     .verdict
.interval:
    ; the certificate's notAfter in the log's [from, until), when it names one
    mov     ecx, HTTPASM_SCT_INTERVAL
    mov     rax, [r15 + httpasm_ct_log.accepts_from]
    mov     rdx, [r15 + httpasm_ct_log.accepts_until]
    mov     rsi, rax
    or      rsi, rdx
    jz      .entry
    mov     rsi, [rbx + ctx.cert + httpasm_certificate.not_after]
    cmp     rsi, rax
    jl      .verdict
    cmp     rsi, rdx
    jge     .verdict
.entry:
    ; ---- the entry, as parts: r13 the kind (bit 0 precert, bit 1 v2), r14 the parts written,
    ; rdi the head's next octet
    xor     eax, eax
    cmp     r13d, HTTPASM_SCT_EMBEDDED
    sete    al                              ; v1: the certificate's own SCTs stand for its precertificate
    cmp     byte [r12 + httpasm_sct.version], HTTPASM_SCT_V1
    je      .kind
    movzx   eax, byte [r12 + httpasm_sct.precert]
    or      eax, 2                          ; v2: the TransItem's type says which
.kind:
    mov     r13d, eax
    lea     rdi, [rsp + J_HEAD]
    mov     rax, [r12 + httpasm_sct.timestamp]
    bswap   rax
    test    r13d, 2
    jnz     .head_v2
    ; v1: sct_version 0, signature_type certificate_timestamp 0, the timestamp, entry_type
    mov     word [rdi], 0
    mov     [rdi + 2], rax
    mov     byte [rdi + 10], 0
    mov     eax, r13d
    mov     [rdi + 11], al                  ; 0 x509_entry, 1 precert_entry
    add     rdi, 12
    test    r13d, 1
    jz      .certificate
    lea     r8, [ct_oid_sct_list]
    mov     r9d, CT_OID_SCT_LIST
    jmp     .issuer
.head_v2:
    ; v2: the TransItem's type x509_entry_v2 (01 00) or precert_entry_v2 (01 01), then the
    ; TimestampedCertificateEntryDataV2's timestamp and issuer_key_hash<32..2^8-1>
    mov     byte [rdi], 1
    mov     ecx, r13d
    and     ecx, 1
    mov     [rdi + 1], cl
    mov     [rdi + 2], rax
    mov     byte [rdi + 10], 32
    add     rdi, 11
    lea     r8, [ct_oid_transparency]
    mov     r9d, CT_OID_TRANSPARENCY
.issuer:
    ; the SHA-256 of the issuer's key (made once a context): an entry that needs it cannot be
    ; rebuilt without it
    push    r8
    push    r9                              ; (the extension to leave out, across the calls)
    push    rdi
    sub     rsp, 8                          ; (three pushes and 8: rsp 16-aligned at the call)
    call    ct_issuer_hash
    add     rsp, 8
    pop     rdi
    pop     r9
    pop     r8
    mov     ecx, HTTPASM_SCT_SIGNATURE
    test    eax, eax
    jnz     .verdict
    movdqu  xmm0, [rbx + ctx.issuer_hash]
    movdqu  xmm1, [rbx + ctx.issuer_hash + 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
    add     rdi, 32
    ; the TBSCertificate: the certificate's own (v2's x509 entry), or the precertificate's
    test    r13d, 1
    jz      .tbs_whole
    push    rdi
    sub     rsp, 8
    lea     rdi, [rsp + 16 + J_TBS]
    mov     rsi, r8
    mov     edx, r9d
    call    ct_tbs_layout                   ; -> eax 1 when the extension is there to leave out
    add     rsp, 8
    pop     rdi
    test    eax, eax
    jz      .tbs_whole                      ; not there: the precertificate's is the certificate's
    ; the new TBSCertificate's 3-octet length (opaque<1..2^24-1>), then its tag and DER length
    mov     rax, [rsp + J_TBS + tl.tbs_length]
    call    ct_der_size
    mov     rcx, [rsp + J_TBS + tl.tbs_length]
    lea     rax, [rax + rcx + 1]            ; the whole TBSCertificate's octets
    mov     ecx, eax
    shr     ecx, 16
    mov     [rdi], cl
    xchg    al, ah
    mov     [rdi + 1], ax
    mov     byte [rdi + 3], 0x30
    add     rdi, 4
    mov     rsi, [rsp + J_TBS + tl.tbs_length]
    call    ct_der_length
    add     rdi, rax
    ; part 0: the head; part 1: the fields before the [3]
    lea     rax, [rsp + J_HEAD]
    mov     [rsp + J_PARTS], rax
    sub     rdi, rax
    mov     [rsp + J_PARTS + 8], rdi
    mov     rax, [rsp + J_TBS + tl.content]
    mov     [rsp + J_PARTS + HA_PART], rax
    mov     rcx, [rsp + J_TBS + tl.a3]
    sub     rcx, rax
    mov     [rsp + J_PARTS + HA_PART + 8], rcx
    mov     r14d, 2
    cmp     qword [rsp + J_TBS + tl.a3_length], 0
    je      .tail                           ; the [3] gone with its only extension
    ; part 2: the [3]'s and the SEQUENCE's new headers; 3 and 4: the extensions around the gap
    lea     rdi, [rsp + J_MID]
    mov     byte [rdi], 0xA3
    inc     rdi
    mov     rsi, [rsp + J_TBS + tl.a3_length]
    call    ct_der_length
    add     rdi, rax
    mov     byte [rdi], 0x30
    inc     rdi
    mov     rsi, [rsp + J_TBS + tl.seq_length]
    call    ct_der_length
    add     rdi, rax
    lea     rax, [rsp + J_MID]
    mov     [rsp + J_PARTS + 2 * HA_PART], rax
    sub     rdi, rax
    mov     [rsp + J_PARTS + 2 * HA_PART + 8], rdi
    mov     r14d, 3
    mov     rax, [rsp + J_TBS + tl.seq]
    mov     rcx, [rsp + J_TBS + tl.cut]
    sub     rcx, rax
    jz      .after                          ; (the gap first: nothing before it)
    mov     [rsp + J_PARTS + 3 * HA_PART], rax
    mov     [rsp + J_PARTS + 3 * HA_PART + 8], rcx
    inc     r14d
.after:
    mov     rax, [rsp + J_TBS + tl.cut_end]
    mov     rcx, [rsp + J_TBS + tl.seq_end]
    sub     rcx, rax
    jz      .tail                           ; (the gap last: nothing after it)
    mov     rdx, r14
    shl     rdx, 4
    mov     [rsp + J_PARTS + rdx], rax
    mov     [rsp + J_PARTS + rdx + 8], rcx
    inc     r14d
    jmp     .tail
.tbs_whole:
    ; the certificate's TBSCertificate as it is: its 3-octet length, then itself
    mov     rax, [rbx + ctx.cert + httpasm_certificate.tbs]
    mov     rcx, [rbx + ctx.cert + httpasm_certificate.tbs_length]
    jmp     .opaque
.certificate:
    ; v1's x509_entry: the certificate itself, an ASN.1Cert
    mov     rcx, [rbx + ctx.input]
    mov     rax, [rcx + httpasm_ct_input.certificate]
    mov     rcx, [rcx + httpasm_ct_input.certificate_length]
.opaque:
    ; rax, rcx = octets that follow as an opaque<1..2^24-1>: its 3-octet length closes the head
    mov     edx, ecx
    shr     edx, 16
    mov     [rdi], dl
    mov     edx, ecx
    xchg    dl, dh
    mov     [rdi + 1], dx
    add     rdi, 3
    lea     rdx, [rsp + J_HEAD]
    mov     [rsp + J_PARTS], rdx
    sub     rdi, rdx
    mov     [rsp + J_PARTS + 8], rdi
    mov     [rsp + J_PARTS + HA_PART], rax
    mov     [rsp + J_PARTS + HA_PART + 8], rcx
    mov     r14d, 2
.tail:
    ; the extensions: their 2-octet length, then themselves (when there are any)
    movzx   eax, word [r12 + httpasm_sct.extensions_length]
    mov     ecx, eax
    xchg    cl, ch
    mov     [rsp + J_TAIL], cx
    mov     rdx, r14
    shl     rdx, 4
    lea     rcx, [rsp + J_TAIL]
    mov     [rsp + J_PARTS + rdx], rcx
    mov     qword [rsp + J_PARTS + rdx + 8], 2
    inc     r14d
    test    eax, eax
    jz      .verify
    mov     rcx, [r12 + httpasm_sct.extensions]
    mov     [rsp + J_PARTS + rdx + HA_PART], rcx
    mov     [rsp + J_PARTS + rdx + HA_PART + 8], rax
    inc     r14d
.verify:
    lea     rax, [r15 + httpasm_ct_log.public_key]
    mov     [rsp + J_JOB + VJ_KEY], rax
    mov     [rsp + J_JOB + VJ_SCHEME], ebp
    mov     [rsp + J_JOB + VJ_COUNT], r14d
    lea     rax, [rsp + J_PARTS]
    mov     [rsp + J_JOB + VJ_PARTS], rax
    mov     rax, [r12 + httpasm_sct.signature]
    mov     [rsp + J_JOB + VJ_SIGNATURE], rax
    movzx   eax, word [r12 + httpasm_sct.signature_length]
    mov     [rsp + J_JOB + VJ_SIGNATURE_LENGTH], rax
    lea     rdi, [rsp + J_JOB]
    call    ha_tls_verify_parts             ; -> 0, or minus an alert
    mov     ecx, HTTPASM_SCT_SIGNATURE
    test    eax, eax
    jnz     .verdict
    mov     ecx, HTTPASM_SCT_VALID
.verdict:
    mov     eax, ecx
.out:
    add     rsp, J_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; ct_context: rdi = a context, rsi = an input, rdx = logs, rcx = their count -> eax 0 with the
;   context made (the certificate read, the time in milliseconds, no issuer hash yet); -1 when the
;   time is before 1970 or past CT_TIME_MAX (its milliseconds would wrap: every SCT then "not in
;   the future", a fail-open), or the certificate is missing, longer than an opaque<1..2^24-1>
;   holds (no entry could carry it), or does not read (httpasm_certificate_read's -1). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ct_context:
    push    rbx                             ; (one push: rsp 16-aligned at the call)
    mov     rbx, rdi
    mov     [rbx + ctx.input], rsi
    mov     [rbx + ctx.logs], rdx
    mov     [rbx + ctx.count], rcx
    mov     dword [rbx + ctx.hashed], 0
    mov     rax, [rsi + httpasm_ct_input.time]
    mov     rcx, CT_TIME_MAX
    cmp     rax, rcx
    mov     eax, -1                         ; (mov leaves the flags)
    ja      .out                            ; before 1970 (unsigned: above it too), or too late
    imul    rax, [rsi + httpasm_ct_input.time], 1000
    mov     [rbx + ctx.time_ms], rax
    mov     rdx, [rsi + httpasm_ct_input.certificate_length]
    mov     rsi, [rsi + httpasm_ct_input.certificate]
    mov     eax, -1
    test    rsi, rsi
    jz      .out
    cmp     rdx, CT_TLS_MAX
    ja      .out
    lea     rdi, [rbx + ctx.cert]
    call    httpasm_certificate_read        ; -> 0, or -1
.out:
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; int httpasm_sct_verify(const httpasm_sct *sct, int source, const httpasm_ct_input *input,
;                        const httpasm_ct_log *logs, size_t count, const httpasm_ct_log **log)
;   One SCT judged (ct_judge) for input's certificate -> eax HTTPASM_SCT_*, *log (log not NULL) the
;   log found or NULL; -1 when sct or input is NULL, source is none of HTTPASM_SCT_EMBEDDED, _TLS
;   and _OCSP, logs is NULL with a count, the time is out of [0, CT_TIME_MAX], or the certificate is
;   missing, too long or does not read (*log then untouched). Clobbers the caller-saved registers.
; Frame: the context.
; -----------------------------------------------------------------------------
SV_CTX      equ 0
SV_FRAME    equ CTX_SIZE + 8                ; (four pushes + it: rsp 16-aligned at the calls)
    times -(SV_FRAME % 16 != 8) db 0

global httpasm_sct_verify:function (httpasm_sct_verify.end - httpasm_sct_verify)
align 16
httpasm_sct_verify:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, SV_FRAME
    mov     r12, rdi                        ; the SCT
    mov     r13d, esi                       ; its source
    mov     r14, r9                         ; where its log goes, or 0
    mov     eax, -1
    test    rdi, rdi
    jz      .out
    test    rdx, rdx
    jz      .out                            ; no input
    lea     r10d, [rsi - HTTPASM_SCT_EMBEDDED]
    cmp     r10d, HTTPASM_SCT_OCSP - HTTPASM_SCT_EMBEDDED
    ja      .out                            ; a source none of the three
    test    rcx, rcx
    jnz     .logs
    test    r8, r8
    jnz     .out                            ; logs NULL with a count
.logs:
    lea     rdi, [rsp + SV_CTX]
    mov     rsi, rdx                        ; the input
    mov     rdx, rcx                        ; the logs
    mov     rcx, r8                         ; their count
    call    ct_context
    test    eax, eax
    jnz     .out                            ; (its -1: the certificate)
    lea     rbx, [rsp + SV_CTX]
    mov     rdi, r12
    mov     esi, r13d
    mov     rdx, r14
    call    ct_judge
.out:
    add     rsp, SV_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; The check's state (httpasm_ct_check's frame): the context first, so that the state's address is
; the context's (ct_judge takes rbx as either).
struc ck
    .ctx:           resb CTX_SIZE
    .ext:           resb httpasm_x509_extensions_size   ; the certificate's extensions (its own SCTs)
    .cursor:        resb httpasm_sct_cursor_size
    .sct:           resb httpasm_sct_size
    .result:        resq 1                  ; the caller's result
    .log:           resq 1                  ; the log ct_judge found
    .embedded:      resq HTTPASM_CT_MAX     ; the logs with a valid SCT of the certificate's own
    .delivered:     resq HTTPASM_CT_MAX     ; ... with a valid TLS or OCSP one
    .e_count:       resd 1
    .d_count:       resd 1
endstruc

; CT_RECORD: rbx = the state, r12b = the source, dl = a verdict -> the result's next record, when
;   it has room (count below HTTPASM_CT_MAX). Clobbers rax, rcx.
%macro CT_RECORD 0
    mov     rcx, [rbx + ck.result]
    mov     eax, [rcx + httpasm_ct_result.count]
    cmp     eax, HTTPASM_CT_MAX
    jae     %%full
    mov     [rcx + httpasm_ct_result.source + rax], r12b
    mov     [rcx + httpasm_ct_result.why + rax], dl
    inc     dword [rcx + httpasm_ct_result.count]
%%full:
%endmacro

; -----------------------------------------------------------------------------
; ct_source: rbx = the check's state, esi = a source, rdi = its list, rdx = the list's octets -> its
;   items walked: each SCT judged and recorded (a valid one's log joins its rule's set, once),
;   each item of another kind recorded UNSUPPORTED, a list or an item that does not read recorded
;   MALFORMED once (the walk ends there). Once HTTPASM_CT_MAX are recorded, the rest are left
;   unread: a peer's list cannot make the client verify more signatures than that. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ct_source:
    push    r12                             ; (one push: rsp 16-aligned at the calls)
    mov     r12d, esi                       ; the source
    mov     rsi, rdi
    lea     rdi, [rbx + ck.cursor]
    call    httpasm_sct_list_init           ; (rsi the list, rdx its octets)
    test    eax, eax
    jz      .walk
    mov     edx, HTTPASM_SCT_MALFORMED
    CT_RECORD
    jmp     .out
.walk:
    mov     rcx, [rbx + ck.result]
    cmp     dword [rcx + httpasm_ct_result.count], HTTPASM_CT_MAX
    jae     .out                            ; the record full: nothing more is read
    lea     rdi, [rbx + ck.cursor]
    lea     rsi, [rbx + ck.sct]
    call    httpasm_sct_next
    test    eax, eax
    jz      .out                            ; the list's end
    js      .malformed
    cmp     eax, 2
    je      .other
    lea     rdi, [rbx + ck.sct]
    mov     esi, r12d
    lea     rdx, [rbx + ck.log]
    call    ct_judge
    mov     edx, eax
    CT_RECORD
    test    edx, edx
    jnz     .walk                           ; (not valid: no rule counts it)
    ; valid: its log joins the rule's set unless it is there already (a log counts once a rule)
    mov     rax, [rbx + ck.log]
    lea     rdi, [rbx + ck.delivered]
    lea     rsi, [rbx + ck.d_count]
    cmp     r12d, HTTPASM_SCT_EMBEDDED
    jne     .join
    lea     rdi, [rbx + ck.embedded]
    lea     rsi, [rbx + ck.e_count]
.join:
    mov     ecx, [rsi]
    xor     r8d, r8d
.seek:
    cmp     r8d, ecx
    jae     .add
    cmp     [rdi + r8 * 8], rax
    je      .walk
    inc     r8d
    jmp     .seek
.add:
    mov     [rdi + rcx * 8], rax            ; (at most HTTPASM_CT_MAX: one a record)
    inc     dword [rsi]
    jmp     .walk
.other:
    mov     edx, HTTPASM_SCT_UNSUPPORTED
    CT_RECORD
    jmp     .walk
.malformed:
    mov     edx, HTTPASM_SCT_MALFORMED
    CT_RECORD
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ct_rule: rdi = a rule's logs, esi = their count -> eax = their distinct operators, edx = 1 when
;   one of them is qualified, usable or read-only now (else 0). A leaf: clobbers rax, rcx, rdx,
;   r8-r11.
; -----------------------------------------------------------------------------
align 16
ct_rule:
    xor     eax, eax
    xor     edx, edx
    xor     ecx, ecx
.log:
    cmp     ecx, esi
    jae     .out
    mov     r8, [rdi + rcx * 8]
    mov     r9d, [r8 + httpasm_ct_log.state]
    dec     r9d                             ; (QUALIFIED 1, USABLE 2, READONLY 3: 0 to 2)
    cmp     r9d, HTTPASM_CT_LOG_READONLY - HTTPASM_CT_LOG_QUALIFIED
    ja      .operator
    mov     edx, 1
.operator:
    ; a new operator unless an earlier log of the set has it
    mov     r9d, [r8 + httpasm_ct_log.operator]
    xor     r10d, r10d
.earlier:
    cmp     r10d, ecx
    jae     .new
    mov     r11, [rdi + r10 * 8]
    cmp     r9d, [r11 + httpasm_ct_log.operator]
    je      .next
    inc     r10d
    jmp     .earlier
.new:
    inc     eax
.next:
    inc     ecx
    jmp     .log
.out:
    ret

; -----------------------------------------------------------------------------
; int httpasm_ct_check(httpasm_ct_result *result, const httpasm_ct_input *input,
;                      const httpasm_ct_log *logs, size_t count, const httpasm_ct_policy *policy)
;   The certificate's own SCTs, then the TLS extension's, then the staple's - each judged and
;   recorded (ct_source) - then the policy (NULL or zeros: the defaults): compliant when the
;   embedded rule holds (as many distinct logs with a valid SCT of the certificate's own as its
;   lifetime asks, from enough operators, one of them current - unless HTTPASM_CT_ANY_LOG) or the
;   delivered rule does (the TLS and OCSP SCTs together, delivered_count logs) -> eax 0; -1 not
;   (result's verdict: the embedded rule's failure when the certificate has valid SCTs of its own,
;   else the delivered rule's, else NO_SCTS); -2 refused - result or input NULL, a reserved field
;   set, logs NULL with a count, the time out of [0, CT_TIME_MAX], or the certificate missing, too
;   long, not reading, or its extensions not reading - with result then untouched. Clobbers the
;   caller-saved registers.
; Frame: the check's state (ck).
; -----------------------------------------------------------------------------
CK_FRAME    equ ((ck_size + 15) & -16) + 8  ; (six pushes + it: rsp 16-aligned at the calls)
    times -(CK_FRAME % 16 != 8) db 0

global httpasm_ct_check:function (httpasm_ct_check.end - httpasm_ct_check)
align 16
httpasm_ct_check:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CK_FRAME
    mov     r12, rdi                        ; the result
    mov     r13, r8                         ; the policy, or 0
    mov     eax, -2
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    cmp     qword [rsi + httpasm_ct_input.reserved], 0
    jne     .out
    test    rdx, rdx
    jnz     .logs
    test    rcx, rcx
    jnz     .out                            ; logs NULL with a count
.logs:
    test    r13, r13
    jz      .read
    cmp     dword [r13 + httpasm_ct_policy.reserved], 0
    jne     .out
.read:
    ; the context (the certificate read), then its extensions: its own SCTs are there
    lea     rdi, [rsp + ck.ctx]
    call    ct_context                      ; (rsi the input, rdx the logs, rcx their count)
    test    eax, eax
    mov     eax, -2
    jnz     .out
    lea     rbx, [rsp + ck.ctx]
    lea     rdi, [rbx + ck.ext]
    lea     rsi, [rbx + ck.ctx + ctx.cert]
    call    httpasm_certificate_extensions
    test    eax, eax
    mov     eax, -2
    jnz     .out
    ; the result, zeroed (88 octets), and the rules' sets empty
    mov     [rbx + ck.result], r12
    pxor    xmm0, xmm0
    movdqu  [r12], xmm0
    movdqu  [r12 + 16], xmm0
    movdqu  [r12 + 32], xmm0
    movdqu  [r12 + 48], xmm0
    movdqu  [r12 + 64], xmm0
    mov     qword [r12 + 80], 0
    times -(httpasm_ct_result_size != 88) db 0
    mov     qword [rbx + ck.e_count], 0     ; (e_count and d_count)
    ; the policy's numbers - a zero field its default - into r13 (count asked of the certificate's
    ; own SCTs), r14b (delivered), r15b (operators), ebp (flags)
    mov     r8d, 180
    mov     r9d, 2                          ; short_count
    mov     r10d, 3                         ; long_count
    mov     r14d, 2                         ; delivered_count
    mov     r15d, 2                         ; operators
    xor     ebp, ebp                        ; flags
    test    r13, r13
    jz      .numbers
    mov     eax, [r13 + httpasm_ct_policy.short_days]
    test    eax, eax
    cmovnz  r8d, eax
    movzx   eax, byte [r13 + httpasm_ct_policy.short_count]
    test    eax, eax
    cmovnz  r9d, eax
    movzx   eax, byte [r13 + httpasm_ct_policy.long_count]
    test    eax, eax
    cmovnz  r10d, eax
    movzx   eax, byte [r13 + httpasm_ct_policy.delivered_count]
    test    eax, eax
    cmovnz  r14d, eax
    movzx   eax, byte [r13 + httpasm_ct_policy.operators]
    test    eax, eax
    cmovnz  r15d, eax
    mov     ebp, [r13 + httpasm_ct_policy.flags]
.numbers:
    ; the certificate's lifetime (notAfter - notBefore) against short_days days: its own SCTs asked
    mov     rax, [rbx + ck.ctx + ctx.cert + httpasm_certificate.not_after]
    sub     rax, [rbx + ck.ctx + ctx.cert + httpasm_certificate.not_before]
    imul    r8, r8, 86400
    mov     r13d, r9d
    cmp     rax, r8
    cmovg   r13d, r10d
    mov     [r12 + httpasm_ct_result.needed], r13d
    ; the sources, in their order: the certificate's own, the TLS extension's, the staple's
    test    dword [rbx + ck.ext + httpasm_x509_extensions.present], HTTPASM_EXT_SCT_LIST
    jz      .tls
    mov     rdi, [rbx + ck.ext + httpasm_x509_extensions.sct_list]
    mov     rdx, [rbx + ck.ext + httpasm_x509_extensions.sct_list_length]
    mov     esi, HTTPASM_SCT_EMBEDDED
    call    ct_source
.tls:
    mov     rcx, [rbx + ck.ctx + ctx.input]
    mov     rdi, [rcx + httpasm_ct_input.tls]
    test    rdi, rdi
    jz      .ocsp
    mov     rdx, [rcx + httpasm_ct_input.tls_length]
    mov     esi, HTTPASM_SCT_TLS
    call    ct_source
.ocsp:
    mov     rcx, [rbx + ck.ctx + ctx.input]
    mov     rdi, [rcx + httpasm_ct_input.ocsp]
    test    rdi, rdi
    jz      .rules
    mov     rdx, [rcx + httpasm_ct_input.ocsp_length]
    mov     esi, HTTPASM_SCT_OCSP
    call    ct_source
.rules:
    mov     eax, [rbx + ck.e_count]
    mov     [r12 + httpasm_ct_result.embedded], eax
    mov     eax, [rbx + ck.d_count]
    mov     [r12 + httpasm_ct_result.delivered], eax
    ; the embedded rule
    lea     rdi, [rbx + ck.embedded]
    mov     esi, [rbx + ck.e_count]
    call    ct_rule                         ; -> eax operators, edx current
    mov     ecx, [rbx + ck.e_count]
    mov     r8d, r13d                       ; (the count it asks)
    call    ct_verdict                      ; -> eax HTTPASM_CT_*
    mov     r9d, eax
    test    eax, eax
    jz      .compliant_e
    ; the delivered rule
    push    r9
    push    r9                              ; (the embedded verdict, across the calls: aligned)
    lea     rdi, [rbx + ck.delivered]
    mov     esi, [rbx + ck.d_count]
    call    ct_rule
    mov     ecx, [rbx + ck.d_count]
    movzx   r8d, r14b
    call    ct_verdict
    pop     r9
    pop     r9
    test    eax, eax
    jz      .compliant_d
    ; neither holds: the embedded rule's failure when the certificate had valid SCTs of its own
    cmp     dword [rbx + ck.e_count], 0
    je      .delivered_failure
    mov     [r12 + httpasm_ct_result.verdict], r9d
    lea     rdi, [rbx + ck.embedded]
    mov     esi, [rbx + ck.e_count]
    call    ct_rule
    mov     [r12 + httpasm_ct_result.operators], eax
    mov     eax, -1
    jmp     .out
.delivered_failure:
    cmp     dword [rbx + ck.d_count], 0
    jne     .delivered_reason
    mov     eax, HTTPASM_CT_NO_SCTS
.delivered_reason:
    mov     [r12 + httpasm_ct_result.verdict], eax
    lea     rdi, [rbx + ck.delivered]
    mov     esi, [rbx + ck.d_count]
    call    ct_rule
    mov     [r12 + httpasm_ct_result.operators], eax
    mov     eax, -1
    jmp     .out
.compliant_e:
    lea     rdi, [rbx + ck.embedded]
    mov     esi, [rbx + ck.e_count]
    jmp     .compliant
.compliant_d:
    lea     rdi, [rbx + ck.delivered]
    mov     esi, [rbx + ck.d_count]
.compliant:
    call    ct_rule
    mov     [r12 + httpasm_ct_result.operators], eax
    xor     eax, eax                        ; (verdict COMPLIANT: 0, as zeroed)
.out:
    add     rsp, CK_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; ct_verdict: ecx = a rule's distinct logs, r8d = the count it asks, eax = their distinct
;   operators, edx = 1 when one is current, r15d = the operators asked, ebp = the policy's flags ->
;   eax = HTTPASM_CT_COMPLIANT, or the first condition that fails: TOO_FEW (none at all is too few
;   too), OPERATORS, NOT_CURRENT (unless HTTPASM_CT_ANY_LOG). A leaf: clobbers rax, rdx.
align 16
ct_verdict:
    cmp     ecx, r8d
    jb      .too_few
    cmp     eax, r15d
    jb      .operators
    test    ebp, HTTPASM_CT_ANY_LOG
    jnz     .compliant
    test    edx, edx
    jz      .not_current
.compliant:
    xor     eax, eax
    ret
.too_few:
    mov     eax, HTTPASM_CT_TOO_FEW
    ret
.operators:
    mov     eax, HTTPASM_CT_OPERATORS
    ret
.not_current:
    mov     eax, HTTPASM_CT_NOT_CURRENT
    ret

; -----------------------------------------------------------------------------
; ha_ct_staple_list (8b): rdi = a stapled OCSPResponse's DER, rsi = its octets, rdx = the end entity
;   (an httpasm_certificate, read), rcx = its issuer's SubjectPublicKeyInfo DER, r8 = its octets ->
;   rax = the SCT list (RFC 6962 3.3: a single response's 1.3.6.1.4.1.11129.2.4.5 extension, which
;   the OCSP reader keeps) of the first single response about the end entity that carries one, rdx
;   = its octets; rax = rdx = 0 when the response does not read or is no successful one, the
;   issuer's key is no SubjectPublicKeyInfo, or no single response with a list names the
;   certificate. A single response names it by serialNumber (the certificate's serial's octets) and
;   issuerKeyHash (the hash, under the single's own algorithm, of the issuer key's bits): one
;   issuer key and one serial are one certificate. issuerNameHash is not compared - a CertID may
;   hash the issuer certificate's own subject, whose encoding can differ from the certificate's
;   issuer field (asn1/revocation.asm's matcher takes either), and the key binds the issuer
;   anyway. The SCTs found ask no trust in the response: each is its log's word, signed over the
;   certificate, which httpasm_ct_check verifies - so an unjudged staple's list is as good as a
;   judged one's. For tls/verify.asm (hidden). Clobbers the caller-saved registers.
; Frame: the response read, its cursor, a single response, a digest (64 octets: SHA-512's).
; -----------------------------------------------------------------------------
SL_RESPONSE     equ 0
SL_CURSOR       equ (SL_RESPONSE + httpasm_ocsp_response_size + 15) & -16
SL_SINGLE       equ (SL_CURSOR + httpasm_ocsp_cursor_size + 15) & -16
SL_DIGEST       equ (SL_SINGLE + httpasm_ocsp_single_size + 15) & -16
SL_FRAME        equ (SL_DIGEST + 64 + 15) & -16 ; (five pushes + it: rsp 16-aligned at the calls)
    times -(SL_FRAME % 16 != 0) db 0

global ha_ct_staple_list:function hidden (ha_ct_staple_list.end - ha_ct_staple_list)
align 16
ha_ct_staple_list:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SL_FRAME
    mov     rbx, rdx                        ; the end entity
    mov     r14, rdi                        ; the response
    mov     r15, rsi                        ; its octets
    ; the issuer key's bits: what an issuerKeyHash hashes
    mov     rdi, rcx
    mov     rsi, r8
    call    ha_key_bits                     ; -> rax, rdx (0, 0: no SubjectPublicKeyInfo)
    mov     r12, rax
    mov     r13, rdx
    test    rax, rax
    jz      .none
    ; the response read, a successful one, its single responses walked
    lea     rdi, [rsp + SL_RESPONSE]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_ocsp_response_read
    test    eax, eax
    jnz     .none
    cmp     dword [rsp + SL_RESPONSE + httpasm_ocsp_response.status], HTTPASM_OCSP_SUCCESSFUL
    jne     .none                           ; (an error status: no single response in it)
    lea     rdi, [rsp + SL_CURSOR]
    lea     rsi, [rsp + SL_RESPONSE]
    call    httpasm_ocsp_cursor_init
.single:
    lea     rdi, [rsp + SL_CURSOR]
    lea     rsi, [rsp + SL_SINGLE]
    call    httpasm_ocsp_next               ; -> 1 a single response, 0 the end, -1 malformed
    cmp     eax, 1
    jne     .none
    cmp     qword [rsp + SL_SINGLE + httpasm_ocsp_single.sct_list], 0
    je      .single                         ; no list in it
    ; its serialNumber: the certificate's
    mov     rcx, [rbx + httpasm_certificate.serial_length]
    cmp     rcx, [rsp + SL_SINGLE + httpasm_ocsp_single.serial_length]
    jne     .single
    mov     rsi, [rbx + httpasm_certificate.serial]
    mov     rdi, [rsp + SL_SINGLE + httpasm_ocsp_single.serial]
    repe    cmpsb                           ; (an INTEGER has one octet at least)
    jne     .single
    ; its issuerKeyHash: the issuer key's bits under the single's algorithm
    mov     edi, [rsp + SL_SINGLE + httpasm_ocsp_single.hash]
    mov     rsi, r12
    mov     rdx, r13
    lea     rcx, [rsp + SL_DIGEST]
    call    ha_ocsp_digest                  ; -> eax its octets (0: a hash the library does not make)
    test    eax, eax
    jz      .single
    cmp     rax, [rsp + SL_SINGLE + httpasm_ocsp_single.key_hash_length]
    jne     .single
    mov     ecx, eax
    lea     rsi, [rsp + SL_DIGEST]
    mov     rdi, [rsp + SL_SINGLE + httpasm_ocsp_single.key_hash]
    repe    cmpsb
    jne     .single
    mov     rax, [rsp + SL_SINGLE + httpasm_ocsp_single.sct_list]
    mov     rdx, [rsp + SL_SINGLE + httpasm_ocsp_single.sct_list_length]
    jmp     .out
.none:
    xor     eax, eax
    xor     edx, edx
.out:
    add     rsp, SL_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
