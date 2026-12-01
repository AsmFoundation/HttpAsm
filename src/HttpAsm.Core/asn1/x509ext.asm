; =============================================================================
; asn1/x509ext.asm - a certificate's extensions (RFC 5280 4.2; M3 step 4b): every extension
; the profile defines read and checked for its syntax, the certificate's extensions taken
; together (each once, the critical ones the library does not know counted), and the readers of
; the structures inside them - GeneralName, PolicyInformation, PolicyMapping, GeneralSubtree,
; DistributionPoint, AccessDescription - that path validation (step 6) and revocation (step 7)
; walk.
;
; httpasm_certificate_extensions(x, certificate) fills an httpasm_x509_extensions from what
; httpasm_certificate_read read: which extensions the certificate carries and which are critical
; (HTTPASM_EXT_* bits), the unknown ones counted - and the unknown critical ones, for which RFC
; 5280 4.2 has a certificate-using system reject the certificate (the caller's decision: step 6
; makes it) - the values of basicConstraints, keyUsage, extKeyUsage's known purposes,
; policyConstraints and inhibitAnyPolicy, and where every other extension's structure lies
; (pointers into the DER, for the readers). It refuses (-1) a certificate whose extensions break
; the profile's rules for their content: a value that is not its syntax; an empty SEQUENCE OF
; the profile sizes 1..MAX; one extension twice (4.2); keyUsage without a named bit (4.2.1.3); a
; negative pathLenConstraint (4.2.1.9); name constraints with neither subtree, or with minimum or
; maximum (4.2.1.10: the profile leaves them out, and a validator that does not process them
; must reject); policy constraints empty (4.2.1.11); one policy twice (4.2.1.4); anyPolicy with
; qualifiers the section does not name (4.2.1.4) or mapped (4.2.1.5); a critical policies
; extension with a qualifier the library cannot interpret (4.2.1.4); a distribution point of
; reasons alone (4.2.1.13), or named relative to a cRLIssuer that holds no distinguished name or
; more than one; RFC 9608's noRevAvail beside cA, CRL distribution points, the freshest CRL or an
; OCSP responder (9608 3: the relying party MUST consider such a certificate invalid). What the
; profile asks only of CAs - which extensions are critical, which present - is recorded, not
; enforced: validation (step 6) decides what a certificate may be used for.
;
; Bounds (a peer's certificate is untrusted input, up to TLS's 2^24 octets): one extension twice
; and one policy twice are found by holding each identifier seen, so a certificate of more than
; HTTPASM_EXT_UNKNOWN_MAX (64) extensions the library does not know, or a certificatePolicies of
; more than HTTPASM_POLICIES_MAX (64) policies, is refused - a resource limit, far past any CA's
; practice, that keeps the work linear in the certificate's size (a pairwise search over its
; elements would let 2 million tiny extensions take hours). The extensions the library knows are
; held once each by their HTTPASM_EXT_ bit.
;
; Leniency, kept on purpose: a named bit list (keyUsage, ReasonFlags) whose encoding keeps
; trailing zero bits (X.690 11.2.2 has DER remove them; CAs long wrote them, and the trust
; stores carry such roots) is taken - its bits are what it says; bits past those the profile
; names are dropped.
;
; GeneralName's forms (4.2.1.6): rfc822Name, dNSName and uniformResourceIdentifier IA5Strings,
; not empty, a dNSName not " " (4.2.1.6's rules for the names a certificate carries; a name
; constraint's base may be empty - 4.2.1.10's "zero or more labels" added to nothing, every name
; of its form, as OpenSSL and Go read it); iPAddress of 4 or 16 octets, 8 or 32 in a name
; constraint (4.2.1.10: address and mask); directoryName a Name (asn1/x500.asm's rules);
; registeredID an OBJECT IDENTIFIER; otherName { type-id, [0] EXPLICIT one value } - RFC 9598's
; SmtpUTF8Mailbox's a UTF8String of a character at least; ediPartyName { [0] DirectoryString
; OPTIONAL, [1] DirectoryString }, each string not empty; x400Address an ORAddress's shape
; (X.411: a SEQUENCE, then an optional SEQUENCE and an optional SET, nothing else; nothing here
; reads its attributes). Whether a name's text follows its own syntax (a DNS name's preferred
; syntax, a mailbox, an absolute URI) is the matching's question (step 6): such a name matches
; nothing there.
;
; Everything is read under DER by asn1/asn1.asm's reader, in place: nothing is copied, no octet
; past an input is read. Not constant time: certificates are public. Every function keeps rbp
; as its frame's base (six pushes and a frame of 8 mod 16: rsp 16-aligned at its calls), so its
; local helpers may move rsp by 8 to call out aligned.
; =============================================================================
default rel
%include "httpasm_core.inc"

extern httpasm_asn1_read                    ; asn1/asn1.asm
extern httpasm_asn1_check
extern httpasm_asn1_check_set_of
extern ha_name_check                        ; asn1/x500.asm: a Name's DER under the certificate's rules

; EX_READ slot, cursor, end: the DER element at cursor (before end) read into slot; on no element
; there, a jump to the enclosing function's .bad. Clobbers the caller-saved registers.
%macro EX_READ 3
    lea     rdi, %1
    mov     rsi, %2
    mov     rdx, %3
    sub     rdx, rsi
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
%endmacro

; EX_CHECK slot, type: the element in slot held to universal type's rules (an IMPLICIT one's
; contents: X.690 8.14.4); on failure a jump to .bad. Clobbers the caller-saved registers.
%macro EX_CHECK 2
    lea     rdi, %1
    mov     esi, %2
    mov     edx, HTTPASM_ASN1_DER
    call    httpasm_asn1_check
    test    eax, eax
    jnz     .bad
%endmacro

; EX_PROLOGUE frame / EX_EPILOGUE frame: the six pushes, the frame (8 mod 16), rbp its base.
%macro EX_PROLOGUE 1
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, %1
    mov     rbp, rsp
%endmacro
%macro EX_EPILOGUE 1
    add     rsp, %1
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
%endmacro

; EX_OID_IS slot, label, length: ZF set when the OBJECT IDENTIFIER in slot has label's contents
; octets (length of them). Clobbers rcx, rsi, rdi.
%macro EX_OID_IS 3
    cmp     qword [%1 + httpasm_asn1.content_length], %3
    jne     %%out
    mov     rsi, [%1 + httpasm_asn1.content]
    lea     rdi, [rel %2]
    mov     ecx, %3
    repe    cmpsb
%%out:
%endmacro

; EX_SEEN table, count, contents, length: ZF set when the identifier contents[0..length) is one of
; the count (a register) (contents, length) pairs at table, rdi then at the pair matched; ZF clear
; when it is none, rdi then at the next free pair. Clobbers rcx, rdx, rsi, rdi and the flags. The
; caller bounds count: the table holds 64 pairs.
%macro EX_SEEN 4
    lea     rdi, %1
    mov     edx, %2
%%pair:
    test    edx, edx
    jz      %%none
    cmp     [rdi + 8], %4
    jne     %%next
    push    rdi
    mov     rsi, [rdi]
    mov     rdi, %3
    mov     rcx, %4
    repe    cmpsb                           ; (a zero length leaves ZF set by the cmp: equal)
    pop     rdi
    je      %%out
%%next:
    add     rdi, 16
    dec     edx
    jmp     %%pair
%%none:
    or      edx, 1                          ; ZF clear: not seen
%%out:
%endmacro

section .rodata
; The identifiers, as their OBJECT IDENTIFIERs' contents octets.
ex_oid_aia:         db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01                  ; 1.3.6.1.5.5.7.1.1
ex_oid_sia:         db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0B                  ; 1.3.6.1.5.5.7.1.11
ex_oid_sct:         db 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02      ; RFC 6962 3.3
ex_oid_delegation:  db 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xDA, 0x4B, 0x2C            ; RFC 9345 4.2
ex_oid_nocheck:     db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05            ; RFC 6960 4.2.2.2.1
ex_oid_any_policy:  db 0x55, 0x1D, 0x20, 0x00                                          ; 2.5.29.32.0
ex_oid_cps:         db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x01                  ; id-qt-cps
ex_oid_unotice:     db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02                  ; id-qt-unotice
ex_oid_ocsp:        db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01                  ; id-ad-ocsp
ex_oid_smtputf8:    db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09                  ; RFC 9598 3
ex_oid_any_eku:     db 0x55, 0x1D, 0x25, 0x00                                          ; anyExtendedKeyUsage
ex_oid_kp:          db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03                        ; id-kp (then 1 2 3 4 8 9)
; issuingDistributionPoint's BOOLEAN fields by their number: [1] onlyContainsUserCerts,
; [2] onlyContainsCACerts, [4] indirectCRL, [5] onlyContainsAttributeCerts (HTTPASM_IDP_*)
ex_idp_bits:        db 0, HTTPASM_IDP_USER_CERTS, HTTPASM_IDP_CA_CERTS, 0, HTTPASM_IDP_INDIRECT, HTTPASM_IDP_ATTRIBUTE_CERTS

; id-ce's extensions (2.5.29.n: contents 55 1D n) by n below 64: the extension's index, its
; HTTPASM_EXT_ bit's number; 0xFF for those the library does not know.
ex_id_ce:
%assign n 0
%rep 64
  %if n == 35
    db HTTPASM_EXT_INDEX_AUTHORITY_KEY_ID
  %elif n == 14
    db HTTPASM_EXT_INDEX_SUBJECT_KEY_ID
  %elif n == 15
    db HTTPASM_EXT_INDEX_KEY_USAGE
  %elif n == 32
    db HTTPASM_EXT_INDEX_CERTIFICATE_POLICIES
  %elif n == 33
    db HTTPASM_EXT_INDEX_POLICY_MAPPINGS
  %elif n == 17
    db HTTPASM_EXT_INDEX_SUBJECT_ALT_NAME
  %elif n == 18
    db HTTPASM_EXT_INDEX_ISSUER_ALT_NAME
  %elif n == 9
    db HTTPASM_EXT_INDEX_SUBJECT_DIRECTORY_ATTRIBUTES
  %elif n == 19
    db HTTPASM_EXT_INDEX_BASIC_CONSTRAINTS
  %elif n == 30
    db HTTPASM_EXT_INDEX_NAME_CONSTRAINTS
  %elif n == 36
    db HTTPASM_EXT_INDEX_POLICY_CONSTRAINTS
  %elif n == 37
    db HTTPASM_EXT_INDEX_EXT_KEY_USAGE
  %elif n == 31
    db HTTPASM_EXT_INDEX_CRL_DISTRIBUTION_POINTS
  %elif n == 54
    db HTTPASM_EXT_INDEX_INHIBIT_ANY_POLICY
  %elif n == 46
    db HTTPASM_EXT_INDEX_FRESHEST_CRL
  %elif n == 56
    db HTTPASM_EXT_INDEX_NO_REV_AVAIL       ; RFC 9608
  %else
    db 0xFF
  %endif
  %assign n n + 1
%endrep

section .text

; -----------------------------------------------------------------------------
; int64_t httpasm_general_name_read(httpasm_general_name *name, const uint8_t *in, size_t length,
;                                   uint32_t flags)
;   The GeneralName at in[0 .. length) (the element there; what follows it is the caller's):
;   its form and value (see the file's header for each form's rules), into name. flags:
;   HTTPASM_GENERAL_NAME_SUBTREE reads a name constraint's base - iPAddress as address and mask
;   (8 or 32 octets), an IA5 form possibly empty; any other bit is refused. Returns the element's
;   length, or -1 (name then all zeros but kind's attempt). Frame: three elements.
; -----------------------------------------------------------------------------
GN_E1       equ 0
GN_E2       equ 32
GN_E3       equ 64
GN_FRAME    equ 104

global httpasm_general_name_read:function (httpasm_general_name_read.end - httpasm_general_name_read)
align 16
httpasm_general_name_read:
    EX_PROLOGUE GN_FRAME
    mov     rbx, rdi                        ; name
    mov     r12, rsi                        ; the cursor
    lea     r13, [rsi + rdx]                ; the end
    mov     r14d, ecx                       ; flags
    xor     eax, eax
    mov     [rbx + httpasm_general_name.kind], rax          ; (kind and reserved)
    mov     [rbx + httpasm_general_name.value], rax
    mov     [rbx + httpasm_general_name.value_length], rax
    mov     [rbx + httpasm_general_name.other_type], rax
    mov     [rbx + httpasm_general_name.other_type_length], rax
    test    r14d, ~HTTPASM_GENERAL_NAME_SUBTREE
    jnz     .bad                            ; flags of no meaning: the caller's mistake, caught
    EX_READ [rbp + GN_E1], r12, r13
    mov     eax, [rbp + GN_E1 + httpasm_asn1.tag]
    mov     ecx, eax
    and     ecx, HTTPASM_ASN1_CLASS
    cmp     ecx, HTTPASM_ASN1_CONTEXT
    jne     .bad                            ; GeneralName is a CHOICE of context tags [0] to [8]
    mov     r15d, eax
    and     r15d, HTTPASM_ASN1_NUMBER       ; the alternative
    cmp     r15d, 8
    ja      .bad
    mov     [rbx + httpasm_general_name.kind], r15d
    ; the form each alternative takes: constructed [0] otherName, [3] x400Address (SEQUENCE),
    ; [4] directoryName (EXPLICIT: a CHOICE), [5] ediPartyName (SEQUENCE); primitive the others
    xor     ecx, ecx
    test    eax, HTTPASM_ASN1_CONSTRUCTED
    setnz   cl
    mov     edx, (1 << 0) | (1 << 3) | (1 << 4) | (1 << 5)
    bt      edx, r15d
    setc    dl
    cmp     cl, dl
    jne     .bad
    mov     rcx, [rbp + GN_E1 + httpasm_asn1.content]
    mov     [rbx + httpasm_general_name.value], rcx
    mov     rcx, [rbp + GN_E1 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_general_name.value_length], rcx
    cmp     r15d, HTTPASM_GN_OTHER
    je      .other
    cmp     r15d, HTTPASM_GN_DIRECTORY
    je      .directory
    cmp     r15d, HTTPASM_GN_EDI_PARTY
    je      .edi
    cmp     r15d, HTTPASM_GN_IP
    je      .ip
    cmp     r15d, HTTPASM_GN_REGISTERED_ID
    je      .registered
    cmp     r15d, HTTPASM_GN_X400
    je      .x400
    ; rfc822Name [1], dNSName [2], uniformResourceIdentifier [6]: IA5Strings
    EX_CHECK [rbp + GN_E1], HTTPASM_ASN1_IA5_STRING
    test    r14d, HTTPASM_GENERAL_NAME_SUBTREE
    jnz     .read                           ; a constraint's base may be empty: every name of its form
    mov     rcx, [rbp + GN_E1 + httpasm_asn1.content_length]
    test    rcx, rcx
    jz      .bad                            ; 4.2.1.6: no empty GeneralName
    cmp     r15d, HTTPASM_GN_DNS
    jne     .read
    cmp     rcx, 1
    jne     .read
    mov     rcx, [rbp + GN_E1 + httpasm_asn1.content]
    cmp     byte [rcx], ' '
    je      .bad                            ; 4.2.1.6: a dNSName of " " MUST NOT be used
    jmp     .read
.registered:
    EX_CHECK [rbp + GN_E1], HTTPASM_ASN1_OID
    jmp     .read
.ip:
    ; network byte order: IPv4's 4 octets, IPv6's 16; in a name constraint, address and mask
    mov     rcx, [rbp + GN_E1 + httpasm_asn1.content_length]
    test    r14d, HTTPASM_GENERAL_NAME_SUBTREE
    jnz     .ip_subtree
    cmp     rcx, 4
    je      .read
    cmp     rcx, 16
    je      .read
    jmp     .bad
.ip_subtree:
    cmp     rcx, 8
    je      .read
    cmp     rcx, 32
    je      .read
    jmp     .bad
.directory:
    ; [4] EXPLICIT Name: the contents are one Name exactly
    mov     rdi, [rbp + GN_E1 + httpasm_asn1.content]
    mov     rsi, [rbp + GN_E1 + httpasm_asn1.content_length]
    call    ha_name_check
    test    eax, eax
    jnz     .bad
    jmp     .read
.x400:
    ; [3] IMPLICIT ORAddress (X.411): built-in-standard-attributes (a SEQUENCE), then
    ; built-in-domain-defined-attributes (a SEQUENCE) and extension-attributes (a SET), both
    ; OPTIONAL, nothing after - its shape; nothing here reads the attributes
    mov     r12, [rbp + GN_E1 + httpasm_asn1.content]
    mov     r13, [rbp + GN_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + GN_E2], r12, r13
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .read
    EX_READ [rbp + GN_E2], r12, r13
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .x400_extensions
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .read
    EX_READ [rbp + GN_E2], r12, r13
.x400_extensions:
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the extension attributes
    jmp     .read
.other:
    ; [0] IMPLICIT SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
    mov     r12, [rbp + GN_E1 + httpasm_asn1.content]
    mov     r13, [rbp + GN_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + GN_E2], r12, r13
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [rbp + GN_E2 + httpasm_asn1.content]
    mov     [rbx + httpasm_general_name.other_type], rax
    mov     rax, [rbp + GN_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_general_name.other_type_length], rax
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    EX_READ [rbp + GN_E3], r12, r13
    cmp     dword [rbp + GN_E3 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .bad
    add     r12, [rbp + GN_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after the value
    ; the value: one element, the whole of [0]'s contents
    mov     r12, [rbp + GN_E3 + httpasm_asn1.content]
    mov     r13, [rbp + GN_E3 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + GN_E2], r12, r13         ; (the type's slot, its fields copied out above)
    mov     rax, [rbp + GN_E2 + httpasm_asn1.length]
    cmp     rax, [rbp + GN_E3 + httpasm_asn1.content_length]
    jne     .bad
    mov     rax, [rbp + GN_E3 + httpasm_asn1.content]
    mov     [rbx + httpasm_general_name.value], rax
    mov     rax, [rbp + GN_E3 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_general_name.value_length], rax
    ; RFC 9598's SmtpUTF8Mailbox: a UTF8String (SIZE (1..MAX); its characters the reader checked)
    cmp     qword [rbx + httpasm_general_name.other_type_length], 8
    jne     .read
    mov     rsi, [rbx + httpasm_general_name.other_type]
    lea     rdi, [rel ex_oid_smtputf8]
    mov     ecx, 8
    repe    cmpsb
    jne     .read
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_UTF8_STRING
    jne     .bad
    cmp     qword [rbp + GN_E2 + httpasm_asn1.content_length], 0
    je      .bad
    jmp     .read
.edi:
    ; [5] IMPLICIT SEQUENCE { nameAssigner [0] DirectoryString OPTIONAL, partyName [1]
    ; DirectoryString }: each [n] EXPLICIT (DirectoryString is a CHOICE), one string inside
    mov     r12, [rbp + GN_E1 + httpasm_asn1.content]
    mov     r13, [rbp + GN_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + GN_E2], r12, r13
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    jne     .edi_party
    call    .directory_string
    jc      .bad
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    EX_READ [rbp + GN_E2], r12, r13
.edi_party:
    cmp     dword [rbp + GN_E2 + httpasm_asn1.tag], HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    jne     .bad
    call    .directory_string
    jc      .bad
    add     r12, [rbp + GN_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
.read:
    mov     rax, [rbp + GN_E1 + httpasm_asn1.length]
.out:
    EX_EPILOGUE GN_FRAME
.bad:
    mov     rax, -1
    jmp     .out
; .directory_string: the [n] EXPLICIT in GN_E2 -> CF clear when its contents are one
; DirectoryString exactly (TeletexString, PrintableString, UniversalString, UTF8String or
; BMPString - their characters the reader checks - of SIZE (1..MAX): not empty). Clobbers the
; caller-saved registers.
.directory_string:
    sub     rsp, 8                          ; (rsp 16-aligned for the reader)
    lea     rdi, [rbp + GN_E3]
    mov     rsi, [rbp + GN_E2 + httpasm_asn1.content]
    mov     rdx, [rbp + GN_E2 + httpasm_asn1.content_length]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    add     rsp, 8
    test    eax, eax
    jnz     .ds_no
    mov     rax, [rbp + GN_E3 + httpasm_asn1.length]
    cmp     rax, [rbp + GN_E2 + httpasm_asn1.content_length]
    jne     .ds_no
    cmp     qword [rbp + GN_E3 + httpasm_asn1.content_length], 0
    je      .ds_no
    mov     eax, [rbp + GN_E3 + httpasm_asn1.tag]
    cmp     eax, 31
    ja      .ds_no                          ; (a constructed or non-universal tag is far past 31)
    mov     ecx, (1 << HTTPASM_ASN1_T61_STRING) | (1 << HTTPASM_ASN1_PRINTABLE_STRING) | (1 << HTTPASM_ASN1_UNIVERSAL_STRING) | (1 << HTTPASM_ASN1_UTF8_STRING) | (1 << HTTPASM_ASN1_BMP_STRING)
    bt      ecx, eax
    cmc                                     ; (CF clear when the type is one of them)
    ret
.ds_no:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; ex_general_names: rdi = a GeneralNames' contents, rsi = their length -> eax = how many names
; (1 at least: SIZE (1..MAX)) and edx = how many of them directoryNames, or eax = -1 when the
; contents are not one GeneralName after another exactly, or empty. Frame: a name.
; ha_general_names is the same function for the library's other files (asn1/crl.asm: an entry's
; certificateIssuer, M3 step 4c): hidden; the System V ABI's registers, called with rsp
; 16-aligned.
; -----------------------------------------------------------------------------
GS_NAME     equ 0
GS_COUNT    equ 40
GS_DIR      equ 48
GS_FRAME    equ 56

global ha_general_names:function hidden
align 16
ha_general_names:
ex_general_names:
    EX_PROLOGUE GS_FRAME
    mov     r12, rdi
    lea     r13, [rdi + rsi]
    mov     qword [rbp + GS_COUNT], 0
    mov     qword [rbp + GS_DIR], 0
.next:
    cmp     r12, r13
    jae     .done
    lea     rdi, [rbp + GS_NAME]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    js      .bad
    add     r12, rax
    inc     qword [rbp + GS_COUNT]
    cmp     dword [rbp + GS_NAME + httpasm_general_name.kind], HTTPASM_GN_DIRECTORY
    jne     .next
    inc     qword [rbp + GS_DIR]
    jmp     .next
.done:
    mov     rax, [rbp + GS_COUNT]
    test    rax, rax
    jz      .bad                            ; SIZE (1..MAX)
    mov     rdx, [rbp + GS_DIR]
.out:
    EX_EPILOGUE GS_FRAME
.bad:
    mov     eax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; int64_t httpasm_policy_read(httpasm_policy_information *policy, const uint8_t *in, size_t length)
;   The PolicyInformation at in[0 .. length) (RFC 5280 4.2.1.4): { policyIdentifier,
;   policyQualifiers SEQUENCE SIZE (1..MAX) OF PolicyQualifierInfo OPTIONAL }, each qualifier {
;   policyQualifierId, qualifier }: id-qt-cps's an IA5String, id-qt-unotice's a UserNotice {
;   noticeRef { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER } OPTIONAL,
;   explicitText DisplayText OPTIONAL } (DisplayText: IA5String, VisibleString, BMPString or
;   UTF8String, at least one character - and past 200 taken, as 4.2.1.4 has certificate users
;   handle them gracefully), any other one element, counted in unknown_qualifiers. anyPolicy
;   (2.5.29.32.0, any_policy 1) with an unknown qualifier is refused: 4.2.1.4 limits its
;   qualifiers to these two. Returns the element's length, or -1. Frame: four elements, cursors,
;   the element's length (the notice reference's reads take the first element's slot).
; -----------------------------------------------------------------------------
PO_E1       equ 0
PO_E2       equ 32
PO_E3       equ 64
PO_E4       equ 96
PO_Q        equ 128                         ; the qualifiers' cursor
PO_Q_END    equ 136                         ; their end
PO_LENGTH   equ 144                         ; the PolicyInformation's whole length: the answer
PO_FRAME    equ 152

global httpasm_policy_read:function (httpasm_policy_read.end - httpasm_policy_read)
align 16
httpasm_policy_read:
    EX_PROLOGUE PO_FRAME
    mov     rbx, rdi                        ; policy
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    xor     eax, eax
    mov     [rbx + httpasm_policy_information.id], rax
    mov     [rbx + httpasm_policy_information.id_length], rax
    mov     [rbx + httpasm_policy_information.qualifiers], rax
    mov     [rbx + httpasm_policy_information.qualifiers_length], rax
    mov     [rbx + httpasm_policy_information.unknown_qualifiers], rax  ; (and any_policy)
    EX_READ [rbp + PO_E1], r12, r13
    cmp     dword [rbp + PO_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rax, [rbp + PO_E1 + httpasm_asn1.length]
    mov     [rbp + PO_LENGTH], rax
    mov     r12, [rbp + PO_E1 + httpasm_asn1.content]
    mov     r13, [rbp + PO_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + PO_E2], r12, r13         ; policyIdentifier
    cmp     dword [rbp + PO_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [rbp + PO_E2 + httpasm_asn1.content]
    mov     [rbx + httpasm_policy_information.id], rax
    mov     rax, [rbp + PO_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_policy_information.id_length], rax
    EX_OID_IS rbp + PO_E2, ex_oid_any_policy, 4
    jne     .identified
    mov     dword [rbx + httpasm_policy_information.any_policy], 1
.identified:
    add     r12, [rbp + PO_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .done                           ; no qualifiers
    EX_READ [rbp + PO_E2], r12, r13         ; policyQualifiers
    cmp     dword [rbp + PO_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + PO_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after them
    mov     rax, [rbp + PO_E2 + httpasm_asn1.content]
    mov     [rbx + httpasm_policy_information.qualifiers], rax
    mov     [rbp + PO_Q], rax
    mov     rcx, [rbp + PO_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_policy_information.qualifiers_length], rcx
    test    rcx, rcx
    jz      .bad                            ; SIZE (1..MAX)
    add     rax, rcx
    mov     [rbp + PO_Q_END], rax
.qualifier:
    mov     r12, [rbp + PO_Q]
    cmp     r12, [rbp + PO_Q_END]
    jae     .qualified
    EX_READ [rbp + PO_E2], r12, [rbp + PO_Q_END]
    cmp     dword [rbp + PO_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + PO_E2 + httpasm_asn1.length]
    mov     [rbp + PO_Q], r12
    mov     r12, [rbp + PO_E2 + httpasm_asn1.content]
    mov     r13, [rbp + PO_E2 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + PO_E3], r12, r13         ; policyQualifierId
    cmp     dword [rbp + PO_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + PO_E3 + httpasm_asn1.length]
    EX_READ [rbp + PO_E4], r12, r13         ; qualifier
    add     r12, [rbp + PO_E4 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; one qualifier exactly
    EX_OID_IS rbp + PO_E3, ex_oid_cps, 8
    je      .cps
    EX_OID_IS rbp + PO_E3, ex_oid_unotice, 8
    je      .notice
    inc     dword [rbx + httpasm_policy_information.unknown_qualifiers]
    jmp     .qualifier
.cps:
    cmp     dword [rbp + PO_E4 + httpasm_asn1.tag], HTTPASM_ASN1_IA5_STRING
    jne     .bad                            ; CPSuri ::= IA5String
    jmp     .qualifier
.notice:
    ; UserNotice ::= SEQUENCE { noticeRef NoticeReference OPTIONAL, explicitText DisplayText OPTIONAL }
    cmp     dword [rbp + PO_E4 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + PO_E4 + httpasm_asn1.content]
    mov     r13, [rbp + PO_E4 + httpasm_asn1.content_length]
    add     r13, r12
    cmp     r12, r13
    je      .qualifier                      ; both absent
    EX_READ [rbp + PO_E3], r12, r13
    cmp     dword [rbp + PO_E3 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .explicit
    ; NoticeReference ::= SEQUENCE { organization DisplayText, noticeNumbers SEQUENCE OF INTEGER }
    ; (read through PO_E1: the policy's own element is no longer needed, its length kept apart;
    ; two pushes keep rsp 16-aligned for the reader)
    add     r12, [rbp + PO_E3 + httpasm_asn1.length]
    push    r12
    push    r13
    mov     r12, [rbp + PO_E3 + httpasm_asn1.content]
    mov     r13, [rbp + PO_E3 + httpasm_asn1.content_length]
    add     r13, r12
    lea     rdi, [rbp + PO_E1]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .notice_bad
    lea     rdi, [rbp + PO_E1]
    call    .display_text
    jc      .notice_bad
    add     r12, [rbp + PO_E1 + httpasm_asn1.length]
    lea     rdi, [rbp + PO_E1]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .notice_bad
    cmp     dword [rbp + PO_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .notice_bad
    add     r12, [rbp + PO_E1 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .notice_bad
    ; noticeNumbers: INTEGERs, one after another exactly
    mov     r12, [rbp + PO_E1 + httpasm_asn1.content]
    mov     r13, [rbp + PO_E1 + httpasm_asn1.content_length]
    add     r13, r12
.number:
    cmp     r12, r13
    jae     .numbered
    lea     rdi, [rbp + PO_E1]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .notice_bad
    cmp     dword [rbp + PO_E1 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .notice_bad
    add     r12, [rbp + PO_E1 + httpasm_asn1.length]
    jmp     .number
.numbered:
    pop     r13
    pop     r12
    cmp     r12, r13
    je      .qualifier                      ; no explicitText
    EX_READ [rbp + PO_E3], r12, r13
.explicit:
    lea     rdi, [rbp + PO_E3]
    call    .display_text
    jc      .bad
    add     r12, [rbp + PO_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad                            ; nothing after explicitText
    jmp     .qualifier
.notice_bad:
    pop     r13
    pop     r12
    jmp     .bad
.qualified:
    ; 4.2.1.4: anyPolicy's qualifiers are limited to the two the section names
    cmp     dword [rbx + httpasm_policy_information.any_policy], 0
    je      .done
    cmp     dword [rbx + httpasm_policy_information.unknown_qualifiers], 0
    jne     .bad
.done:
    mov     rax, [rbp + PO_LENGTH]
.out:
    EX_EPILOGUE PO_FRAME
.bad:
    mov     rax, -1
    jmp     .out
; .display_text: rdi = an element -> CF clear when it is a DisplayText: IA5String, VisibleString,
; BMPString or UTF8String (their characters the reader checked) of one character at least.
; Clobbers rax.
.display_text:
    mov     eax, [rdi + httpasm_asn1.tag]
    cmp     eax, HTTPASM_ASN1_IA5_STRING
    je      .dt_length
    cmp     eax, HTTPASM_ASN1_VISIBLE_STRING
    je      .dt_length
    cmp     eax, HTTPASM_ASN1_BMP_STRING
    je      .dt_length
    cmp     eax, HTTPASM_ASN1_UTF8_STRING
    jne     .dt_no
.dt_length:
    cmp     qword [rdi + httpasm_asn1.content_length], 1
    jb      .dt_no                          ; SIZE (1..200): none is not one
    clc
    ret
.dt_no:
    stc
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_policy_mapping_read(httpasm_policy_mapping *mapping, const uint8_t *in, size_t length)
;   The PolicyMapping at in[0 .. length) (RFC 5280 4.2.1.5): SEQUENCE { issuerDomainPolicy,
;   subjectDomainPolicy }, both OBJECT IDENTIFIERs, neither anyPolicy (4.2.1.5: MUST NOT; RFC
;   5280 6.1.4 (a) fails such a path). Returns the element's length, or -1 (mapping then holds
;   what was read before the failure, zeros for the rest). Frame: two elements.
; -----------------------------------------------------------------------------
PM_E1       equ 0
PM_E2       equ 32
PM_FRAME    equ 72

global httpasm_policy_mapping_read:function (httpasm_policy_mapping_read.end - httpasm_policy_mapping_read)
align 16
httpasm_policy_mapping_read:
    EX_PROLOGUE PM_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    xor     eax, eax
    mov     [rbx + httpasm_policy_mapping.issuer_domain], rax
    mov     [rbx + httpasm_policy_mapping.issuer_domain_length], rax
    mov     [rbx + httpasm_policy_mapping.subject_domain], rax
    mov     [rbx + httpasm_policy_mapping.subject_domain_length], rax
    EX_READ [rbp + PM_E1], r12, r13
    cmp     dword [rbp + PM_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + PM_E1 + httpasm_asn1.content]
    mov     r13, [rbp + PM_E1 + httpasm_asn1.content_length]
    add     r13, r12
    xor     r14d, r14d                      ; 0: issuerDomainPolicy, 16: subjectDomainPolicy
.policy:
    EX_READ [rbp + PM_E2], r12, r13
    cmp     dword [rbp + PM_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    EX_OID_IS rbp + PM_E2, ex_oid_any_policy, 4
    je      .bad
    mov     rax, [rbp + PM_E2 + httpasm_asn1.content]
    mov     [rbx + r14 + httpasm_policy_mapping.issuer_domain], rax
    mov     rax, [rbp + PM_E2 + httpasm_asn1.content_length]
    mov     [rbx + r14 + httpasm_policy_mapping.issuer_domain_length], rax
    add     r12, [rbp + PM_E2 + httpasm_asn1.length]
    add     r14d, 16
    cmp     r14d, 32
    jb      .policy
    cmp     r12, r13
    jne     .bad
    mov     rax, [rbp + PM_E1 + httpasm_asn1.length]
.out:
    EX_EPILOGUE PM_FRAME
.bad:
    mov     rax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_general_subtree_read(httpasm_general_name *base, const uint8_t *in, size_t length)
;   The GeneralSubtree at in[0 .. length) (RFC 5280 4.2.1.10): SEQUENCE { base GeneralName -
;   read as a constraint's base (HTTPASM_GENERAL_NAME_SUBTREE) - with neither minimum nor
;   maximum }: the profile has minimum 0 (DER leaves the default out) and maximum absent, and a
;   validator that does not process other values must reject them. Returns the element's length,
;   or -1. Frame: an element.
; -----------------------------------------------------------------------------
ST_E1       equ 0
ST_FRAME    equ 40

global httpasm_general_subtree_read:function (httpasm_general_subtree_read.end - httpasm_general_subtree_read)
align 16
httpasm_general_subtree_read:
    EX_PROLOGUE ST_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    xor     eax, eax                        ; base starts all zeros (the read below writes it whole)
    mov     [rbx + httpasm_general_name.kind], rax
    mov     [rbx + httpasm_general_name.value], rax
    mov     [rbx + httpasm_general_name.value_length], rax
    mov     [rbx + httpasm_general_name.other_type], rax
    mov     [rbx + httpasm_general_name.other_type_length], rax
    EX_READ [rbp + ST_E1], r12, r13
    cmp     dword [rbp + ST_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rdi, rbx
    mov     rsi, [rbp + ST_E1 + httpasm_asn1.content]
    mov     rdx, [rbp + ST_E1 + httpasm_asn1.content_length]
    mov     ecx, HTTPASM_GENERAL_NAME_SUBTREE
    call    httpasm_general_name_read
    test    rax, rax
    js      .bad
    cmp     rax, [rbp + ST_E1 + httpasm_asn1.content_length]
    jne     .bad                            ; minimum, maximum, or anything after the base
    mov     rax, [rbp + ST_E1 + httpasm_asn1.length]
.out:
    EX_EPILOGUE ST_FRAME
.bad:
    mov     rax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_distribution_point_read(httpasm_distribution_point *point, const uint8_t *in,
;                                         size_t length)
;   The DistributionPoint at in[0 .. length) (RFC 5280 4.2.1.13): SEQUENCE { distributionPoint
;   [0] EXPLICIT DistributionPointName OPTIONAL, reasons [1] IMPLICIT ReasonFlags OPTIONAL,
;   cRLIssuer [2] IMPLICIT GeneralNames OPTIONAL }, DistributionPointName a CHOICE of fullName [0]
;   GeneralNames and nameRelativeToCRLIssuer [1] RelativeDistinguishedName; either
;   distributionPoint or cRLIssuer present (not reasons alone), and nameRelativeToCRLIssuer only
;   without a cRLIssuer (the fragment then follows the certificate issuer's name) or with one
;   holding exactly one directoryName (4.2.1.13: the fragment is appended to that name; more
;   than one is its MUST NOT). point: the name's kind (HTTPASM_DP_NONE, _FULL_NAME, _RELATIVE)
;   and contents, the reasons' bits (bit n as 1 << n; all nine when absent: the point serves
;   every reason), the cRLIssuer's contents and its directoryNames. Returns the element's
;   length, or -1. Frame: two elements (the name's own read is ex_dp_name's), the fields' order.
; -----------------------------------------------------------------------------
DP_E1       equ 0
DP_E2       equ 32
DP_STATE    equ 96                          ; the last field read: 0 none, 1, 2, 3
DP_FRAME    equ 104

global httpasm_distribution_point_read:function (httpasm_distribution_point_read.end - httpasm_distribution_point_read)
align 16
httpasm_distribution_point_read:
    EX_PROLOGUE DP_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    xor     eax, eax
    mov     [rbx + httpasm_distribution_point.name_kind], rax          ; (and reasons)
    mov     [rbx + httpasm_distribution_point.reasons_present], rax    ; (and crl_issuer_names)
    mov     [rbx + httpasm_distribution_point.name], rax
    mov     [rbx + httpasm_distribution_point.name_length], rax
    mov     [rbx + httpasm_distribution_point.crl_issuer], rax
    mov     [rbx + httpasm_distribution_point.crl_issuer_length], rax
    mov     dword [rbx + httpasm_distribution_point.reasons], 0x1FF    ; absent: every reason
    mov     qword [rbp + DP_STATE], 0
    EX_READ [rbp + DP_E1], r12, r13
    cmp     dword [rbp + DP_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + DP_E1 + httpasm_asn1.content]
    mov     r13, [rbp + DP_E1 + httpasm_asn1.content_length]
    add     r13, r12
.field:
    cmp     r12, r13
    jae     .fields
    EX_READ [rbp + DP_E2], r12, r13
    add     r12, [rbp + DP_E2 + httpasm_asn1.length]
    mov     eax, [rbp + DP_E2 + httpasm_asn1.tag]
    mov     ecx, eax
    and     ecx, ~HTTPASM_ASN1_CONSTRUCTED
    sub     ecx, HTTPASM_ASN1_CONTEXT       ; the field's number, 0 to 2 (another class wraps far past)
    cmp     ecx, 2
    ja      .bad
    lea     edx, [rcx + 1]
    cmp     rdx, [rbp + DP_STATE]
    jbe     .bad                            ; out of order, or twice
    mov     [rbp + DP_STATE], rdx
    test    ecx, ecx
    jz      .point
    cmp     ecx, 1
    je      .reasons
    ; cRLIssuer [2] IMPLICIT GeneralNames
    test    eax, HTTPASM_ASN1_CONSTRUCTED
    jz      .bad
    mov     rdi, [rbp + DP_E2 + httpasm_asn1.content]
    mov     rsi, [rbp + DP_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_distribution_point.crl_issuer], rdi
    mov     [rbx + httpasm_distribution_point.crl_issuer_length], rsi
    call    ex_general_names
    test    eax, eax
    js      .bad
    mov     [rbx + httpasm_distribution_point.crl_issuer_names], edx
    jmp     .field
.reasons:
    ; ReasonFlags ::= BIT STRING: bit n of the string as 1 << n (unused 0 to privilegeWithdrawn
    ; 7, aACompromise 8)
    test    eax, HTTPASM_ASN1_CONSTRUCTED
    jnz     .bad
    EX_CHECK [rbp + DP_E2], HTTPASM_ASN1_BIT_STRING
    mov     rsi, [rbp + DP_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + DP_E2 + httpasm_asn1.content_length]
    call    ex_bits
    mov     [rbx + httpasm_distribution_point.reasons], eax
    mov     dword [rbx + httpasm_distribution_point.reasons_present], 1
    jmp     .field
.point:
    ; distributionPoint [0] EXPLICIT DistributionPointName (ex_dp_name: a CRL's issuing
    ; distribution point reads the same field)
    lea     rdi, [rbp + DP_E2]
    call    ex_dp_name
    test    eax, eax
    js      .bad
    mov     [rbx + httpasm_distribution_point.name_kind], eax
    mov     [rbx + httpasm_distribution_point.name], rdx
    mov     [rbx + httpasm_distribution_point.name_length], rcx
    jmp     .field
.fields:
    ; 4.2.1.13: not reasons alone - distributionPoint or cRLIssuer; nameRelativeToCRLIssuer
    ; without a cRLIssuer, or with one of exactly one directoryName (the name it extends)
    cmp     dword [rbx + httpasm_distribution_point.name_kind], HTTPASM_DP_NONE
    jne     .named
    cmp     qword [rbx + httpasm_distribution_point.crl_issuer], 0
    je      .bad
.named:
    cmp     dword [rbx + httpasm_distribution_point.name_kind], HTTPASM_DP_RELATIVE
    jne     .done
    cmp     qword [rbx + httpasm_distribution_point.crl_issuer], 0
    je      .done                           ; relative to the certificate's issuer
    cmp     dword [rbx + httpasm_distribution_point.crl_issuer_names], 1
    jne     .bad
.done:
    mov     rax, [rbp + DP_E1 + httpasm_asn1.length]
.out:
    EX_EPILOGUE DP_FRAME
.bad:
    mov     rax, -1
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ex_dp_name: rdi = a distributionPoint field's element ([0] EXPLICIT DistributionPointName, a
; CHOICE: a certificate's DistributionPoint and a CRL's IssuingDistributionPoint both carry it)
; -> eax = HTTPASM_DP_FULL_NAME or HTTPASM_DP_RELATIVE, rdx = the name's contents, rcx = their
; length; eax = -1 when the field is not constructed or not one name exactly: fullName [0]
; GeneralNames of one name at least, or nameRelativeToCRLIssuer [1] a RelativeDistinguishedName
; (ex_rdn: a non-empty SET OF in DER's order of { type, value }). Frame: an element.
; -----------------------------------------------------------------------------
DN_E1       equ 0
DN_FRAME    equ 40

align 16
ex_dp_name:
    EX_PROLOGUE DN_FRAME
    mov     rbx, rdi
    test    dword [rbx + httpasm_asn1.tag], HTTPASM_ASN1_CONSTRUCTED
    jz      .bad
    mov     r12, [rbx + httpasm_asn1.content]
    mov     r13, [rbx + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + DN_E1], r12, r13
    mov     rax, [rbp + DN_E1 + httpasm_asn1.length]
    cmp     rax, [rbx + httpasm_asn1.content_length]
    jne     .bad                            ; one name exactly
    mov     eax, [rbp + DN_E1 + httpasm_asn1.tag]
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 0
    je      .full_name
    cmp     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED | 1
    jne     .bad
    ; nameRelativeToCRLIssuer [1] IMPLICIT RelativeDistinguishedName
    lea     rdi, [rbp + DN_E1]
    call    ex_rdn
    test    eax, eax
    jnz     .bad
    mov     eax, HTTPASM_DP_RELATIVE
    jmp     .named
.full_name:
    ; fullName [0] IMPLICIT GeneralNames
    mov     rdi, [rbp + DN_E1 + httpasm_asn1.content]
    mov     rsi, [rbp + DN_E1 + httpasm_asn1.content_length]
    call    ex_general_names
    test    eax, eax
    js      .bad
    mov     eax, HTTPASM_DP_FULL_NAME
.named:
    mov     rdx, [rbp + DN_E1 + httpasm_asn1.content]
    mov     rcx, [rbp + DN_E1 + httpasm_asn1.content_length]
.out:
    EX_EPILOGUE DN_FRAME
.bad:
    mov     eax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; ex_bits: rsi = a BIT STRING's contents (the initial octet, then the bits), rcx = their count
; (1 at least: the reader checked) -> eax = the string's bits 0 to 8 as 1 << n (bit 0 the first
; octet's top bit; a named bit list's), the bits past 8 dropped. Clobbers rdx, r8.
; -----------------------------------------------------------------------------
align 16
ex_bits:
    xor     eax, eax
    cmp     rcx, 2
    jb      .done                           ; no bits at all
    movzx   edx, byte [rsi + 1]
    mov     r8d, 8
.reverse:
    ; the octet's bit i (shifted out first for i = 0) is the string's bit 7 - i: rcl moves each
    ; earlier one up, so after eight the octet's bit 0 sits at eax's bit 7 and its bit 7 at bit 0
    shr     edx, 1
    rcl     eax, 1
    dec     r8d
    jnz     .reverse
    cmp     rcx, 3
    jb      .done
    test    byte [rsi + 2], 0x80            ; bit 8: the second octet's top bit
    jz      .done
    or      eax, 1 << 8
.done:
    ret

; -----------------------------------------------------------------------------
; ex_count: rsi = a non-negative INTEGER's contents (DER's fewest octets: the reader checked),
; rcx = their count -> eax = its value, at most 2^31 - 1 (a SkipCerts or pathLenConstraint past
; that is no limit any path reaches), CF clear; CF set when it is negative (0..MAX). Clobbers rdx.
; -----------------------------------------------------------------------------
align 16
ex_count:
    test    byte [rsi], 0x80
    jnz     .negative
    mov     eax, 0x7FFFFFFF
    cmp     rcx, 4
    ja      .done                           ; five octets or more: 2^31 at least
    xor     eax, eax
    xor     edx, edx
.octet:
    shl     eax, 8
    mov     al, [rsi + rdx]
    inc     rdx
    cmp     rdx, rcx
    jb      .octet
.done:
    clc
    ret
.negative:
    stc
    ret

; -----------------------------------------------------------------------------
; ex_rdn: rdi = an element holding a RelativeDistinguishedName's SET OF (under its own or an
; IMPLICIT tag; constructed - its one caller, the distribution point's [1], checked the tag, and
; httpasm_asn1_check_set_of refuses a primitive element too) -> eax = 0 when it is a non-empty
; SET OF in DER's order of { OBJECT IDENTIFIER, one value } exactly (a Name's RDN by
; asn1/x500.asm's rules), else -1. Frame: an element.
; -----------------------------------------------------------------------------
RD_E1       equ 0
RD_FRAME    equ 40

align 16
ex_rdn:
    EX_PROLOGUE RD_FRAME
    mov     rbx, rdi
    cmp     qword [rbx + httpasm_asn1.content_length], 0
    je      .bad                            ; SET SIZE (1..MAX)
    mov     rdi, rbx
    mov     esi, HTTPASM_ASN1_DER
    call    httpasm_asn1_check_set_of
    test    eax, eax
    jnz     .bad
    mov     r12, [rbx + httpasm_asn1.content]
    mov     r13, [rbx + httpasm_asn1.content_length]
    add     r13, r12
.attribute:
    cmp     r12, r13
    jae     .good
    EX_READ [rbp + RD_E1], r12, r13
    cmp     dword [rbp + RD_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + RD_E1 + httpasm_asn1.length]
    mov     r14, [rbp + RD_E1 + httpasm_asn1.content]
    mov     r15, [rbp + RD_E1 + httpasm_asn1.content_length]
    add     r15, r14
    EX_READ [rbp + RD_E1], r14, r15         ; the type
    cmp     dword [rbp + RD_E1 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r14, [rbp + RD_E1 + httpasm_asn1.length]
    EX_READ [rbp + RD_E1], r14, r15         ; the value
    add     r14, [rbp + RD_E1 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    jmp     .attribute
.good:
    xor     eax, eax
.out:
    EX_EPILOGUE RD_FRAME
.bad:
    mov     eax, -1
    jmp     .out

; -----------------------------------------------------------------------------
; int64_t httpasm_access_description_read(httpasm_access_description *description,
;                                         const uint8_t *in, size_t length)
;   The AccessDescription at in[0 .. length) (RFC 5280 4.2.2.1): SEQUENCE { accessMethod OBJECT
;   IDENTIFIER, accessLocation GeneralName }. Returns the element's length, or -1. Frame: two
;   elements.
; -----------------------------------------------------------------------------
AD_E1       equ 0
AD_E2       equ 32
AD_FRAME    equ 72

global httpasm_access_description_read:function (httpasm_access_description_read.end - httpasm_access_description_read)
align 16
httpasm_access_description_read:
    EX_PROLOGUE AD_FRAME
    mov     rbx, rdi
    mov     r12, rsi
    lea     r13, [rsi + rdx]
    xor     eax, eax                        ; the whole struct zeros first (the location too)
    mov     [rbx + httpasm_access_description.method], rax
    mov     [rbx + httpasm_access_description.method_length], rax
    mov     [rbx + httpasm_access_description.location + httpasm_general_name.kind], rax
    mov     [rbx + httpasm_access_description.location + httpasm_general_name.value], rax
    mov     [rbx + httpasm_access_description.location + httpasm_general_name.value_length], rax
    mov     [rbx + httpasm_access_description.location + httpasm_general_name.other_type], rax
    mov     [rbx + httpasm_access_description.location + httpasm_general_name.other_type_length], rax
    EX_READ [rbp + AD_E1], r12, r13
    cmp     dword [rbp + AD_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     r12, [rbp + AD_E1 + httpasm_asn1.content]
    mov     r13, [rbp + AD_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + AD_E2], r12, r13
    cmp     dword [rbp + AD_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [rbp + AD_E2 + httpasm_asn1.content]
    mov     [rbx + httpasm_access_description.method], rax
    mov     rax, [rbp + AD_E2 + httpasm_asn1.content_length]
    mov     [rbx + httpasm_access_description.method_length], rax
    add     r12, [rbp + AD_E2 + httpasm_asn1.length]
    lea     rdi, [rbx + httpasm_access_description.location]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    js      .bad
    add     r12, rax
    cmp     r12, r13
    jne     .bad                            ; one location exactly
    mov     rax, [rbp + AD_E1 + httpasm_asn1.length]
.out:
    EX_EPILOGUE AD_FRAME
.bad:
    mov     rax, -1
    jmp     .out
.end:

; ---- the extensions' parsers -----------------------------------------------------------------
; Each: rdi = the httpasm_x509_extensions, rsi = the extnValue's contents (the extension's own
; DER), rdx = their end, ecx = 1 when the extension is critical, r8 = a field's offset in the
; struct where one parser serves two extensions -> eax = 0, or -1 when the value is not the
; extension's syntax or breaks a rule of its content. They share one frame shape (PF_*): rbx =
; the struct, r12/r13 the cursor and end, r14d critical, r15 the field's offset.

PF_E1       equ 0
PF_E2       equ 32
PF_E3       equ 64
PF_S        equ 96                          ; a reader's struct (64 octets: the largest is 56)
PF_T        equ 160                         ; a second one
PF_A        equ 224                         ; scratch
PF_B        equ 232
PF_FRAME    equ 248                         ; (six pushes + 248: rsp 16-aligned)

; PF_ENTER [frame]: the frame (PF_FRAME unless a parser needs more) and the arguments in their
; registers.
%macro PF_ENTER 0-1 PF_FRAME
    EX_PROLOGUE %1
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    mov     r14d, ecx
    mov     r15, r8
%endmacro

; PF_WHOLE tag: the value one element of that tag exactly, read into PF_E1, the cursor and end
; then over its contents.
%macro PF_WHOLE 1
    EX_READ [rbp + PF_E1], r12, r13
    cmp     dword [rbp + PF_E1 + httpasm_asn1.tag], %1
    jne     .bad
    mov     rax, [rbp + PF_E1 + httpasm_asn1.length]
    add     rax, r12
    cmp     rax, r13
    jne     .bad
    mov     r12, [rbp + PF_E1 + httpasm_asn1.content]
    mov     r13, [rbp + PF_E1 + httpasm_asn1.content_length]
    add     r13, r12
%endmacro

; PF_LEAVE [frame]: .good answers 0, .bad -1, both through the epilogue of PF_ENTER's frame.
%macro PF_LEAVE 0-1 PF_FRAME
.good:
    xor     eax, eax
.out:
    EX_EPILOGUE %1
.bad:
    mov     eax, -1
    jmp     .out
%endmacro

; authorityKeyIdentifier (4.2.1.1): SEQUENCE { keyIdentifier [0] OCTET STRING OPTIONAL,
; authorityCertIssuer [1] GeneralNames OPTIONAL, authorityCertSerialNumber [2] INTEGER OPTIONAL },
; in order, the last two both or neither (the module's own rule). r8 = the keyIdentifier field's
; offset in the struct: the three fields follow it, 16 octets apart (AKI_*), in
; httpasm_x509_extensions and httpasm_x509_crl_extensions alike (a CRL's 5.2.1 is the same extension).
AKI_KEY     equ 0                           ; keyIdentifier, its length
AKI_ISSUER  equ 16                          ; authorityCertIssuer, its length
AKI_SERIAL  equ 32                          ; authorityCertSerialNumber, its length
align 16
ex_p_aki:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    xor     eax, eax
    mov     [rbp + PF_A], rax               ; the last field read (1 to 3)
.field:
    cmp     r12, r13
    jae     .fields
    EX_READ [rbp + PF_E2], r12, r13
    add     r12, [rbp + PF_E2 + httpasm_asn1.length]
    mov     eax, [rbp + PF_E2 + httpasm_asn1.tag]
    mov     ecx, eax
    and     ecx, ~HTTPASM_ASN1_CONSTRUCTED
    sub     ecx, HTTPASM_ASN1_CONTEXT
    cmp     ecx, 2
    ja      .bad
    lea     edx, [rcx + 1]
    cmp     rdx, [rbp + PF_A]
    jbe     .bad                            ; out of order, or twice
    mov     [rbp + PF_A], rdx
    test    ecx, ecx
    jz      .key_id
    cmp     ecx, 1
    je      .issuer
    test    eax, HTTPASM_ASN1_CONSTRUCTED   ; [2] IMPLICIT CertificateSerialNumber
    jnz     .bad
    EX_CHECK [rbp + PF_E2], HTTPASM_ASN1_INTEGER
    mov     rax, [rbp + PF_E2 + httpasm_asn1.content]
    mov     [rbx + r15 + AKI_SERIAL], rax
    mov     rax, [rbp + PF_E2 + httpasm_asn1.content_length]
    mov     [rbx + r15 + AKI_SERIAL + 8], rax
    jmp     .field
.issuer:
    test    eax, HTTPASM_ASN1_CONSTRUCTED   ; [1] IMPLICIT GeneralNames
    jz      .bad
    mov     rdi, [rbp + PF_E2 + httpasm_asn1.content]
    mov     rsi, [rbp + PF_E2 + httpasm_asn1.content_length]
    mov     [rbx + r15 + AKI_ISSUER], rdi
    mov     [rbx + r15 + AKI_ISSUER + 8], rsi
    call    ex_general_names
    test    eax, eax
    js      .bad
    jmp     .field
.key_id:
    test    eax, HTTPASM_ASN1_CONSTRUCTED   ; [0] IMPLICIT KeyIdentifier (OCTET STRING)
    jnz     .bad
    mov     rax, [rbp + PF_E2 + httpasm_asn1.content]
    mov     [rbx + r15 + AKI_KEY], rax
    mov     rax, [rbp + PF_E2 + httpasm_asn1.content_length]
    mov     [rbx + r15 + AKI_KEY + 8], rax
    jmp     .field
.fields:
    ; (both pointers non-NULL when present: a GeneralNames and an INTEGER have contents)
    xor     eax, eax
    cmp     qword [rbx + r15 + AKI_ISSUER], 0
    setne   al
    xor     ecx, ecx
    cmp     qword [rbx + r15 + AKI_SERIAL], 0
    setne   cl
    cmp     eax, ecx
    jne     .bad                            ; one without the other
    jmp     .good
    PF_LEAVE

; subjectKeyIdentifier (4.2.1.2): an OCTET STRING.
align 16
ex_p_ski:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_OCTET_STRING
    mov     [rbx + httpasm_x509_extensions.subject_key_id], r12
    sub     r13, r12
    mov     [rbx + httpasm_x509_extensions.subject_key_id_length], r13
    jmp     .good
    PF_LEAVE

; keyUsage (4.2.1.3): a BIT STRING with one bit set at least (its MUST) among the nine the
; profile names - bits past decipherOnly name no use, so a string of those alone permits
; nothing and is refused as one without a bit; bits 0 to 8 kept.
align 16
ex_p_ku:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_BIT_STRING
    mov     rsi, r12
    mov     rcx, r13
    sub     rcx, r12
    call    ex_bits
    test    eax, eax
    jz      .bad
    mov     [rbx + httpasm_x509_extensions.key_usage], eax
    jmp     .good
    PF_LEAVE

; certificatePolicies (4.2.1.4): SEQUENCE SIZE (1..MAX) OF PolicyInformation - at most
; HTTPASM_POLICIES_MAX of them (the file's header) - no policy twice; critical, every qualifier
; one the library interprets (4.2.1.4: interpret, or reject). Its frame holds each identifier
; read: a policy is held to those before it, never by reading the list again.
PP_IDS      equ PF_FRAME                    ; (contents, length) of each policy read
PP_FRAME    equ PF_FRAME + 16 * HTTPASM_POLICIES_MAX    ; (8 mod 16 still: rsp 16-aligned)

align 16
ex_p_policies:
    PF_ENTER PP_FRAME
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad                            ; SIZE (1..MAX)
    mov     [rbx + httpasm_x509_extensions.policies], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_x509_extensions.policies_length], rax
    xor     r15d, r15d                      ; the policies read
.policy:
    cmp     r12, r13
    jae     .good
    cmp     r15d, HTTPASM_POLICIES_MAX
    jae     .bad                            ; past the bound: refused (a resource limit)
    lea     rdi, [rbp + PF_S]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    call    httpasm_policy_read
    test    rax, rax
    js      .bad
    add     r12, rax
    test    r14d, r14d
    jz      .unique
    cmp     dword [rbp + PF_S + httpasm_policy_information.unknown_qualifiers], 0
    jne     .bad                            ; critical: a qualifier the library cannot interpret
.unique:
    ; 4.2.1.4: a policy OID MUST NOT appear twice - this one's against those before it
    mov     r8, [rbp + PF_S + httpasm_policy_information.id]
    mov     r9, [rbp + PF_S + httpasm_policy_information.id_length]
    EX_SEEN [rbp + PP_IDS], r15d, r8, r9
    je      .bad
    mov     [rdi], r8                       ; (rdi: the next free pair)
    mov     [rdi + 8], r9
    inc     r15d
    jmp     .policy
    PF_LEAVE PP_FRAME

; policyMappings (4.2.1.5): SEQUENCE SIZE (1..MAX) OF PolicyMapping, none from or to anyPolicy.
align 16
ex_p_mappings:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad
    mov     [rbx + httpasm_x509_extensions.policy_mappings], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_x509_extensions.policy_mappings_length], rax
.mapping:
    cmp     r12, r13
    jae     .good
    lea     rdi, [rbp + PF_S]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    call    httpasm_policy_mapping_read
    test    rax, rax
    js      .bad
    add     r12, rax
    jmp     .mapping
    PF_LEAVE

; subjectAltName, issuerAltName (4.2.1.6, 4.2.1.7): GeneralNames, one name at least; r8 = the
; field's offset (subject_alt_names or issuer_alt_names).
align 16
ex_p_alt_names:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    mov     [rbx + r15], r12
    mov     rsi, r13
    sub     rsi, r12
    mov     [rbx + r15 + 8], rsi
    mov     rdi, r12
    call    ex_general_names
    test    eax, eax
    js      .bad
    jmp     .good
    PF_LEAVE

; subjectDirectoryAttributes (4.2.1.8): SEQUENCE SIZE (1..MAX) OF Attribute { type, values SET
; OF AttributeValue } (one value at least, in DER's order).
align 16
ex_p_sda:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad
    mov     [rbx + httpasm_x509_extensions.subject_directory_attributes], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_x509_extensions.subject_directory_attributes_length], rax
.attribute:
    cmp     r12, r13
    jae     .good
    EX_READ [rbp + PF_E1], r12, r13
    cmp     dword [rbp + PF_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + PF_E1 + httpasm_asn1.length]
    mov     r14, [rbp + PF_E1 + httpasm_asn1.content]
    mov     r15, [rbp + PF_E1 + httpasm_asn1.content_length]
    add     r15, r14
    EX_READ [rbp + PF_E2], r14, r15
    cmp     dword [rbp + PF_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r14, [rbp + PF_E2 + httpasm_asn1.length]
    EX_READ [rbp + PF_E2], r14, r15
    cmp     dword [rbp + PF_E2 + httpasm_asn1.tag], HTTPASM_ASN1_SET
    jne     .bad
    add     r14, [rbp + PF_E2 + httpasm_asn1.length]
    cmp     r14, r15
    jne     .bad
    cmp     qword [rbp + PF_E2 + httpasm_asn1.content_length], 0
    je      .bad
    lea     rdi, [rbp + PF_E2]
    mov     esi, HTTPASM_ASN1_DER
    call    httpasm_asn1_check_set_of
    test    eax, eax
    jnz     .bad
    jmp     .attribute
    PF_LEAVE

; basicConstraints (4.2.1.9): SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER
; (0..MAX) OPTIONAL } - DER leaves FALSE out, so a cA present is TRUE; pathLenConstraint
; non-negative (its MUST), kept at most 2^31 - 1.
align 16
ex_p_bc:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .good                           ; an end entity's { }
    EX_READ [rbp + PF_E2], r12, r13
    cmp     dword [rbp + PF_E2 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .length
    mov     rax, [rbp + PF_E2 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER's DEFAULT is left out (X.690 11.5)
    mov     dword [rbx + httpasm_x509_extensions.ca], 1
    add     r12, [rbp + PF_E2 + httpasm_asn1.length]
    cmp     r12, r13
    je      .good
    EX_READ [rbp + PF_E2], r12, r13
.length:
    cmp     dword [rbp + PF_E2 + httpasm_asn1.tag], HTTPASM_ASN1_INTEGER
    jne     .bad
    add     r12, [rbp + PF_E2 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     rsi, [rbp + PF_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + PF_E2 + httpasm_asn1.content_length]
    call    ex_count
    jc      .bad                            ; 4.2.1.9: greater than or equal to zero
    mov     [rbx + httpasm_x509_extensions.path_length], eax
    jmp     .good
    PF_LEAVE

; nameConstraints (4.2.1.10): SEQUENCE { permittedSubtrees [0] GeneralSubtrees OPTIONAL,
; excludedSubtrees [1] GeneralSubtrees OPTIONAL }, in order, one at least, each SIZE (1..MAX) of
; GeneralSubtrees without minimum or maximum (httpasm_general_subtree_read).
align 16
ex_p_nc:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad                            ; 4.2.1.10: not an empty sequence
    xor     r14d, r14d                      ; the next tag allowed: [0] then [1]
.subtrees:
    cmp     r12, r13
    jae     .good
    EX_READ [rbp + PF_E1], r12, r13
    add     r12, [rbp + PF_E1 + httpasm_asn1.length]
    mov     eax, [rbp + PF_E1 + httpasm_asn1.tag]
    sub     eax, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED
    cmp     eax, 1
    ja      .bad
    cmp     eax, r14d
    jb      .bad                            ; out of order, or twice
    lea     r14d, [rax + 1]
    mov     rcx, [rbp + PF_E1 + httpasm_asn1.content]
    mov     rdx, [rbp + PF_E1 + httpasm_asn1.content_length]
    test    rdx, rdx
    jz      .bad                            ; GeneralSubtrees SIZE (1..MAX)
    shl     eax, 4                          ; (16 octets a field: permitted, then excluded)
    mov     [rbx + rax + httpasm_x509_extensions.permitted_subtrees], rcx
    mov     [rbx + rax + httpasm_x509_extensions.permitted_subtrees_length], rdx
    mov     [rbp + PF_A], rcx
    add     rcx, rdx
    mov     [rbp + PF_B], rcx
.subtree:
    mov     rsi, [rbp + PF_A]
    cmp     rsi, [rbp + PF_B]
    jae     .subtrees
    lea     rdi, [rbp + PF_S]
    mov     rdx, [rbp + PF_B]
    sub     rdx, rsi
    call    httpasm_general_subtree_read
    test    rax, rax
    js      .bad
    add     [rbp + PF_A], rax
    jmp     .subtree
    PF_LEAVE

; policyConstraints (4.2.1.11): SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL,
; inhibitPolicyMapping [1] SkipCerts OPTIONAL }, in order, one at least, each non-negative.
align 16
ex_p_pc:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad                            ; 4.2.1.11: not an empty sequence
    xor     r14d, r14d
.field:
    cmp     r12, r13
    jae     .good
    EX_READ [rbp + PF_E1], r12, r13
    add     r12, [rbp + PF_E1 + httpasm_asn1.length]
    mov     eax, [rbp + PF_E1 + httpasm_asn1.tag]
    sub     eax, HTTPASM_ASN1_CONTEXT       ; [0] or [1] IMPLICIT INTEGER: primitive
    cmp     eax, 1
    ja      .bad
    cmp     eax, r14d
    jb      .bad
    lea     r14d, [rax + 1]
    mov     r15d, eax
    EX_CHECK [rbp + PF_E1], HTTPASM_ASN1_INTEGER
    mov     rsi, [rbp + PF_E1 + httpasm_asn1.content]
    mov     rcx, [rbp + PF_E1 + httpasm_asn1.content_length]
    call    ex_count
    jc      .bad
    mov     [rbx + r15 * 4 + httpasm_x509_extensions.require_explicit_policy], eax
    jmp     .field
    PF_LEAVE

; extKeyUsage (4.2.1.12): SEQUENCE SIZE (1..MAX) OF KeyPurposeId; the purposes the library knows
; as HTTPASM_EKU_* bits, any other as HTTPASM_EKU_OTHER.
align 16
ex_p_eku:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad
    mov     [rbx + httpasm_x509_extensions.ext_key_usages], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_x509_extensions.ext_key_usages_length], rax
.purpose:
    cmp     r12, r13
    jae     .good
    EX_READ [rbp + PF_E1], r12, r13
    cmp     dword [rbp + PF_E1 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + PF_E1 + httpasm_asn1.length]
    mov     r14d, HTTPASM_EKU_ANY
    EX_OID_IS rbp + PF_E1, ex_oid_any_eku, 4
    je      .known
    mov     r14d, HTTPASM_EKU_OTHER
    cmp     qword [rbp + PF_E1 + httpasm_asn1.content_length], 8
    jne     .known
    mov     rsi, [rbp + PF_E1 + httpasm_asn1.content]
    lea     rdi, [rel ex_oid_kp]
    mov     ecx, 7
    repe    cmpsb
    jne     .known
    movzx   eax, byte [rsi]                 ; id-kp's arc: serverAuth 1 ... OCSPSigning 9
    mov     r14d, HTTPASM_EKU_SERVER_AUTH
    cmp     eax, 1
    je      .known
    mov     r14d, HTTPASM_EKU_CLIENT_AUTH
    cmp     eax, 2
    je      .known
    mov     r14d, HTTPASM_EKU_CODE_SIGNING
    cmp     eax, 3
    je      .known
    mov     r14d, HTTPASM_EKU_EMAIL_PROTECTION
    cmp     eax, 4
    je      .known
    mov     r14d, HTTPASM_EKU_TIME_STAMPING
    cmp     eax, 8
    je      .known
    mov     r14d, HTTPASM_EKU_OCSP_SIGNING
    cmp     eax, 9
    je      .known
    mov     r14d, HTTPASM_EKU_OTHER
.known:
    or      [rbx + httpasm_x509_extensions.ext_key_usage], r14d
    jmp     .purpose
    PF_LEAVE

; cRLDistributionPoints, freshestCRL (4.2.1.13, 4.2.1.15; a CRL's freshestCRL, 5.2.6): SEQUENCE
; SIZE (1..MAX) OF DistributionPoint; r8 = the field's offset. edx = 1 when a point carries reasons
; or a cRLIssuer (a CRL's freshestCRL must not: 5.2.6), else 0.
align 16
ex_p_points:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad
    mov     [rbx + r15], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + r15 + 8], rax
    mov     qword [rbp + PF_A], 0
.point:
    cmp     r12, r13
    jae     .pointed
    lea     rdi, [rbp + PF_S]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    call    httpasm_distribution_point_read
    test    rax, rax
    js      .bad
    add     r12, rax
    mov     eax, [rbp + PF_S + httpasm_distribution_point.reasons_present]
    or      rax, [rbp + PF_S + httpasm_distribution_point.crl_issuer]
    jz      .point
    mov     qword [rbp + PF_A], 1
    jmp     .point
.pointed:
    xor     eax, eax
    mov     rdx, [rbp + PF_A]
    EX_EPILOGUE PF_FRAME
.bad:
    mov     eax, -1
    xor     edx, edx
    EX_EPILOGUE PF_FRAME

; inhibitAnyPolicy (4.2.1.14): SkipCerts, an INTEGER (0..MAX).
align 16
ex_p_iap:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_INTEGER
    mov     rsi, r12
    mov     rcx, r13
    sub     rcx, r12
    call    ex_count
    jc      .bad
    mov     [rbx + httpasm_x509_extensions.inhibit_any_policy], eax
    jmp     .good
    PF_LEAVE

; authorityInfoAccess, subjectInfoAccess (4.2.2.1, 4.2.2.2): SEQUENCE SIZE (1..MAX) OF
; AccessDescription; r8 = the field's offset. edx: bit 0 when an accessMethod is id-ad-ocsp (RFC
; 9608's rule on noRevAvail reads it), bit 1 when one is other than id-ad-caIssuers (a CRL's
; authorityInfoAccess may hold no other: 5.2.7); 0 when neither.
align 16
ex_p_access:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad
    mov     [rbx + r15], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + r15 + 8], rax
    mov     qword [rbp + PF_A], 0
.description:
    cmp     r12, r13
    jae     .described
    lea     rdi, [rbp + PF_S]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    call    httpasm_access_description_read
    test    rax, rax
    js      .bad
    add     r12, rax
    ; id-ad-ocsp and id-ad-caIssuers share their first seven octets (1.3.6.1.5.5.7.48), then 1, 2
    cmp     qword [rbp + PF_S + httpasm_access_description.method_length], 8
    jne     .other
    mov     rsi, [rbp + PF_S + httpasm_access_description.method]
    lea     rdi, [rel ex_oid_ocsp]
    mov     ecx, 7
    repe    cmpsb
    jne     .other
    movzx   eax, byte [rsi]                 ; (rsi: the eighth octet)
    cmp     eax, 2
    je      .description                    ; id-ad-caIssuers
    cmp     eax, 1
    jne     .other
    or      qword [rbp + PF_A], 3           ; id-ad-ocsp: an OCSP responder, and no caIssuers
    jmp     .description
.other:
    or      qword [rbp + PF_A], 2
    jmp     .description
.described:
    xor     eax, eax
    mov     rdx, [rbp + PF_A]
    EX_EPILOGUE PF_FRAME
.bad:
    mov     eax, -1
    xor     edx, edx
    EX_EPILOGUE PF_FRAME

; The SCT list (RFC 6962 3.3): an OCTET STRING holding the TLS SignedCertificateTimestampList -
; opaque SerializedSCT<1..2^16-1>, in a list<1..2^16-1> - its lengths exact.
align 16
ex_p_sct:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_OCTET_STRING
    mov     [rbx + httpasm_x509_extensions.sct_list], r12
    mov     rax, r13
    sub     rax, r12
    mov     [rbx + httpasm_x509_extensions.sct_list_length], rax
    cmp     rax, 2
    jb      .bad
    movzx   ecx, word [r12]
    rol     cx, 8                           ; the list's length, big-endian
    test    ecx, ecx
    jz      .bad                            ; <1..2^16-1>
    lea     rdx, [rcx + 2]
    cmp     rax, rdx
    jne     .bad
    add     r12, 2
.sct:
    cmp     r12, r13
    jae     .good
    mov     rax, r13
    sub     rax, r12
    cmp     rax, 2
    jb      .bad
    movzx   ecx, word [r12]
    rol     cx, 8
    test    ecx, ecx
    jz      .bad                            ; SerializedSCT<1..2^16-1>
    lea     rdx, [rcx + 2]
    cmp     rax, rdx
    jb      .bad
    add     r12, rdx
    jmp     .sct
    PF_LEAVE

; noRevAvail (RFC 9608), DelegationUsage (RFC 9345), id-pkix-ocsp-nocheck (RFC 6960): NULL.
align 16
ex_p_null:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_NULL
    jmp     .good
    PF_LEAVE

; -----------------------------------------------------------------------------
; int httpasm_certificate_extensions(httpasm_x509_extensions *x, const httpasm_certificate *c)
;   Reads every extension of c (httpasm_certificate_read's): see this file's header. x is
;   written whole (zeros, -1 for the counts the certificate does not set) before anything is
;   read. c is taken as untrusted too (a struct no reader filled): its extensions field must name
;   one Extensions SEQUENCE exactly, of one extension at least, each of the certificate's shape.
;   Returns 0, or -1 (x's fields then unspecified). Frame: the extension walk's elements, its
;   cursor, the current extnValue, the unknown extensions' identifiers seen.
; -----------------------------------------------------------------------------
CE_E1       equ 0                           ; the Extensions SEQUENCE; an Extension
CE_E2       equ 32                          ; the extnID
CE_E3       equ 64                          ; critical, extnValue
CE_CURSOR   equ 96                          ; the next Extension
CE_END      equ 104                         ; the Extensions' end
CE_VALUE    equ 112                         ; the extnValue's contents
CE_VALUE_END equ 120
CE_CRITICAL equ 128
CE_OCSP     equ 136                         ; authorityInfoAccess names an OCSP responder
CE_SEEN     equ 144                         ; (contents, length) of each unknown extnID read
CE_FRAME    equ CE_SEEN + 16 * HTTPASM_EXT_UNKNOWN_MAX + 8     ; (8 mod 16: rsp 16-aligned)

global httpasm_certificate_extensions:function (httpasm_certificate_extensions.end - httpasm_certificate_extensions)
align 16
httpasm_certificate_extensions:
    EX_PROLOGUE CE_FRAME
    mov     rbx, rdi                        ; x
    mov     r12, rsi                        ; the certificate
    xor     eax, eax
    mov     ecx, httpasm_x509_extensions_size / 8
    rep     stosq
    mov     eax, -1
    mov     [rbx + httpasm_x509_extensions.path_length], eax
    mov     [rbx + httpasm_x509_extensions.require_explicit_policy], eax
    mov     [rbx + httpasm_x509_extensions.inhibit_policy_mapping], eax
    mov     [rbx + httpasm_x509_extensions.inhibit_any_policy], eax
    mov     qword [rbp + CE_OCSP], 0
    mov     rsi, [r12 + httpasm_certificate.extensions]
    test    rsi, rsi
    jz      .good                           ; none (v1, v2, or v3 without [3])
    mov     rdx, [r12 + httpasm_certificate.extensions_length]
    add     rdx, rsi
    EX_READ [rbp + CE_E1], rsi, rdx
    cmp     dword [rbp + CE_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rax, [rbp + CE_E1 + httpasm_asn1.length]
    cmp     rax, [r12 + httpasm_certificate.extensions_length]
    jne     .bad                            ; the field names the one SEQUENCE exactly
    cmp     qword [rbp + CE_E1 + httpasm_asn1.content_length], 0
    je      .bad                            ; Extensions SIZE (1..MAX)
    mov     rax, [rbp + CE_E1 + httpasm_asn1.content]
    mov     [rbp + CE_CURSOR], rax
    add     rax, [rbp + CE_E1 + httpasm_asn1.content_length]
    mov     [rbp + CE_END], rax
.extension:
    mov     r12, [rbp + CE_CURSOR]
    cmp     r12, [rbp + CE_END]
    jae     .all
    ; Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
    EX_READ [rbp + CE_E1], r12, [rbp + CE_END]
    cmp     dword [rbp + CE_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + CE_E1 + httpasm_asn1.length]
    mov     [rbp + CE_CURSOR], r12
    mov     r12, [rbp + CE_E1 + httpasm_asn1.content]
    mov     r13, [rbp + CE_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + CE_E2], r12, r13
    cmp     dword [rbp + CE_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + CE_E2 + httpasm_asn1.length]
    mov     qword [rbp + CE_CRITICAL], 0
    EX_READ [rbp + CE_E3], r12, r13
    cmp     dword [rbp + CE_E3 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .value
    mov     rax, [rbp + CE_E3 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER leaves the DEFAULT out
    mov     qword [rbp + CE_CRITICAL], 1
    add     r12, [rbp + CE_E3 + httpasm_asn1.length]
    EX_READ [rbp + CE_E3], r12, r13
.value:
    cmp     dword [rbp + CE_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + CE_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     rax, [rbp + CE_E3 + httpasm_asn1.content]
    mov     [rbp + CE_VALUE], rax
    add     rax, [rbp + CE_E3 + httpasm_asn1.content_length]
    mov     [rbp + CE_VALUE_END], rax
    ; which extension: id-ce's by its last arc, the rest by their whole identifier
    mov     rsi, [rbp + CE_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + CE_E2 + httpasm_asn1.content_length]
    mov     eax, -1
    cmp     rcx, 3
    jne     .long
    cmp     word [rsi], 0x1D55              ; 55 1D
    jne     .known
    movzx   edx, byte [rsi + 2]
    cmp     edx, 64
    jae     .known
    lea     rax, [rel ex_id_ce]
    movzx   eax, byte [rax + rdx]
    cmp     eax, 0xFF
    jne     .known
    mov     eax, -1
    jmp     .known
.long:
    mov     eax, HTTPASM_EXT_INDEX_AUTHORITY_INFO_ACCESS
    EX_OID_IS rbp + CE_E2, ex_oid_aia, 8
    je      .known
    mov     eax, HTTPASM_EXT_INDEX_SUBJECT_INFO_ACCESS
    EX_OID_IS rbp + CE_E2, ex_oid_sia, 8
    je      .known
    mov     eax, HTTPASM_EXT_INDEX_SCT_LIST
    EX_OID_IS rbp + CE_E2, ex_oid_sct, 10
    je      .known
    mov     eax, HTTPASM_EXT_INDEX_DELEGATION_USAGE
    EX_OID_IS rbp + CE_E2, ex_oid_delegation, 9
    je      .known
    mov     eax, HTTPASM_EXT_INDEX_OCSP_NO_CHECK
    EX_OID_IS rbp + CE_E2, ex_oid_nocheck, 9
    je      .known
    mov     eax, -1
.known:
    test    eax, eax
    jns     .recognized
    ; an extension the library does not know: 4.2's "no extension twice" by its identifier's
    ; octets against the unknown ones before it (the known ones are never equal to it), then
    ; counted, its criticality kept apart
    mov     r14d, [rbx + httpasm_x509_extensions.unknown]
    cmp     r14d, HTTPASM_EXT_UNKNOWN_MAX
    jae     .bad                            ; past the bound: refused (a resource limit)
    mov     r8, [rbp + CE_E2 + httpasm_asn1.content]
    mov     r9, [rbp + CE_E2 + httpasm_asn1.content_length]
    EX_SEEN [rbp + CE_SEEN], r14d, r8, r9
    je      .bad                            ; the same extension twice
    mov     [rdi], r8                       ; (rdi: the next free pair)
    mov     [rdi + 8], r9
    inc     dword [rbx + httpasm_x509_extensions.unknown]
    mov     rax, [rbp + CE_CRITICAL]
    add     [rbx + httpasm_x509_extensions.unknown_critical], eax
    jmp     .extension
.recognized:
    ; one the library knows: its bit, set once - a second instance is 4.2's MUST NOT
    mov     r14d, eax                       ; its index
    mov     ecx, [rbx + httpasm_x509_extensions.present]
    bts     ecx, eax
    jc      .bad                            ; the same extension twice
    mov     [rbx + httpasm_x509_extensions.present], ecx
    cmp     qword [rbp + CE_CRITICAL], 0
    je      .parse
    mov     ecx, [rbx + httpasm_x509_extensions.critical]
    bts     ecx, eax
    mov     [rbx + httpasm_x509_extensions.critical], ecx
.parse:
    mov     rdi, rbx
    mov     rsi, [rbp + CE_VALUE]
    mov     rdx, [rbp + CE_VALUE_END]
    mov     rcx, [rbp + CE_CRITICAL]
    xor     r8d, r8d
    cmp     r14d, HTTPASM_EXT_INDEX_AUTHORITY_KEY_ID
    je      .aki
    cmp     r14d, HTTPASM_EXT_INDEX_SUBJECT_KEY_ID
    je      .ski
    cmp     r14d, HTTPASM_EXT_INDEX_KEY_USAGE
    je      .ku
    cmp     r14d, HTTPASM_EXT_INDEX_CERTIFICATE_POLICIES
    je      .policies
    cmp     r14d, HTTPASM_EXT_INDEX_POLICY_MAPPINGS
    je      .mappings
    cmp     r14d, HTTPASM_EXT_INDEX_SUBJECT_ALT_NAME
    je      .san
    cmp     r14d, HTTPASM_EXT_INDEX_ISSUER_ALT_NAME
    je      .ian
    cmp     r14d, HTTPASM_EXT_INDEX_SUBJECT_DIRECTORY_ATTRIBUTES
    je      .sda
    cmp     r14d, HTTPASM_EXT_INDEX_BASIC_CONSTRAINTS
    je      .bc
    cmp     r14d, HTTPASM_EXT_INDEX_NAME_CONSTRAINTS
    je      .nc
    cmp     r14d, HTTPASM_EXT_INDEX_POLICY_CONSTRAINTS
    je      .pc
    cmp     r14d, HTTPASM_EXT_INDEX_EXT_KEY_USAGE
    je      .eku
    cmp     r14d, HTTPASM_EXT_INDEX_CRL_DISTRIBUTION_POINTS
    je      .crldp
    cmp     r14d, HTTPASM_EXT_INDEX_INHIBIT_ANY_POLICY
    je      .iap
    cmp     r14d, HTTPASM_EXT_INDEX_FRESHEST_CRL
    je      .freshest
    cmp     r14d, HTTPASM_EXT_INDEX_AUTHORITY_INFO_ACCESS
    je      .aia
    cmp     r14d, HTTPASM_EXT_INDEX_SUBJECT_INFO_ACCESS
    je      .sia
    cmp     r14d, HTTPASM_EXT_INDEX_SCT_LIST
    je      .sct
    call    ex_p_null                       ; noRevAvail, DelegationUsage, ocsp-nocheck: NULL
    jmp     .parsed
.aki:
    mov     r8d, httpasm_x509_extensions.authority_key_id
    call    ex_p_aki
    jmp     .parsed
.ski:
    call    ex_p_ski
    jmp     .parsed
.ku:
    call    ex_p_ku
    jmp     .parsed
.policies:
    call    ex_p_policies
    jmp     .parsed
.mappings:
    call    ex_p_mappings
    jmp     .parsed
.san:
    mov     r8d, httpasm_x509_extensions.subject_alt_names
    call    ex_p_alt_names
    jmp     .parsed
.ian:
    mov     r8d, httpasm_x509_extensions.issuer_alt_names
    call    ex_p_alt_names
    jmp     .parsed
.sda:
    call    ex_p_sda
    jmp     .parsed
.bc:
    call    ex_p_bc
    jmp     .parsed
.nc:
    call    ex_p_nc
    jmp     .parsed
.pc:
    call    ex_p_pc
    jmp     .parsed
.eku:
    call    ex_p_eku
    jmp     .parsed
.crldp:
    mov     r8d, httpasm_x509_extensions.crl_distribution_points
    call    ex_p_points
    jmp     .parsed
.freshest:
    mov     r8d, httpasm_x509_extensions.freshest_crl
    call    ex_p_points
    jmp     .parsed
.iap:
    call    ex_p_iap
    jmp     .parsed
.aia:
    mov     r8d, httpasm_x509_extensions.authority_info_access
    call    ex_p_access
    and     edx, 1                          ; (an OCSP responder: RFC 9608's rule below)
    mov     [rbp + CE_OCSP], rdx
    jmp     .parsed
.sia:
    mov     r8d, httpasm_x509_extensions.subject_info_access
    call    ex_p_access
    jmp     .parsed
.sct:
    call    ex_p_sct
.parsed:
    test    eax, eax
    jnz     .bad
    jmp     .extension
.all:
    ; RFC 9608 3: noRevAvail beside cA, a CRL's distribution points, the freshest CRL or an OCSP
    ; responder makes the certificate invalid (the relying party's MUST)
    test    dword [rbx + httpasm_x509_extensions.present], HTTPASM_EXT_NO_REV_AVAIL
    jz      .good
    cmp     dword [rbx + httpasm_x509_extensions.ca], 0
    jne     .bad
    test    dword [rbx + httpasm_x509_extensions.present], HTTPASM_EXT_CRL_DISTRIBUTION_POINTS | HTTPASM_EXT_FRESHEST_CRL
    jnz     .bad
    cmp     qword [rbp + CE_OCSP], 0
    jne     .bad
.good:
    xor     eax, eax
.out:
    EX_EPILOGUE CE_FRAME
.bad:
    mov     eax, -1
    jmp     .out
.end:

; ---- CRLs (RFC 5280 5.2; M3 step 4c) --------------------------------------------------------------

; cRLNumber (5.2.3), and deltaCRLIndicator's BaseCRLNumber (5.2.4): an INTEGER (0..MAX); r8 = the
; field's offset (its contents and their length: comparing two numbers is revocation's, step 7).
; One longer than 20 octets is taken: 5.2.3 bars CRL issuers from it and has verifiers handle 20
; at least.
align 16
ex_p_number:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_INTEGER
    test    byte [r12], 0x80
    jnz     .bad                            ; negative: not (0..MAX)
    mov     [rbx + r15], r12
    sub     r13, r12
    mov     [rbx + r15 + 8], r13
    jmp     .good
    PF_LEAVE

; issuingDistributionPoint (5.2.5): SEQUENCE { distributionPoint [0] DistributionPointName
; OPTIONAL, onlyContainsUserCerts [1] BOOLEAN DEFAULT FALSE, onlyContainsCACerts [2] BOOLEAN
; DEFAULT FALSE, onlySomeReasons [3] ReasonFlags OPTIONAL, indirectCRL [4] BOOLEAN DEFAULT FALSE,
; onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }: in order; a BOOLEAN present only as TRUE
; (DER leaves the DEFAULT out); at most one of [1], [2] and [5]; not empty (5.2.5: with every
; BOOLEAN FALSE the distribution point or the reasons must be there - under DER, a field at all).
; The BOOLEANs into idp_flags (HTTPASM_IDP_*), the reasons into idp_reasons, the name into idp_*.
align 16
ex_p_idp:
    PF_ENTER
    PF_WHOLE HTTPASM_ASN1_SEQUENCE
    cmp     r12, r13
    je      .bad                            ; 5.2.5: not an empty sequence
    xor     r14d, r14d                      ; the least field number allowed next
.field:
    cmp     r12, r13
    jae     .fields
    EX_READ [rbp + PF_E1], r12, r13
    add     r12, [rbp + PF_E1 + httpasm_asn1.length]
    mov     eax, [rbp + PF_E1 + httpasm_asn1.tag]
    mov     ecx, eax
    and     ecx, ~HTTPASM_ASN1_CONSTRUCTED
    sub     ecx, HTTPASM_ASN1_CONTEXT       ; the field's number (another class wraps far past 5)
    cmp     ecx, 5
    ja      .bad
    cmp     ecx, r14d
    jb      .bad                            ; out of order, or twice
    lea     r14d, [rcx + 1]
    test    ecx, ecx
    jz      .name
    cmp     ecx, 3
    je      .reasons
    ; [1], [2], [4], [5]: IMPLICIT BOOLEAN, written only as TRUE
    test    eax, HTTPASM_ASN1_CONSTRUCTED
    jnz     .bad
    mov     r15d, ecx
    EX_CHECK [rbp + PF_E1], HTTPASM_ASN1_BOOLEAN
    mov     rax, [rbp + PF_E1 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER leaves the DEFAULT out
    lea     rax, [rel ex_idp_bits]
    movzx   eax, byte [rax + r15]
    or      [rbx + httpasm_x509_crl_extensions.idp_flags], eax
    jmp     .field
.reasons:
    ; onlySomeReasons [3] IMPLICIT ReasonFlags: bit n of the string as 1 << n
    test    eax, HTTPASM_ASN1_CONSTRUCTED
    jnz     .bad
    EX_CHECK [rbp + PF_E1], HTTPASM_ASN1_BIT_STRING
    mov     rsi, [rbp + PF_E1 + httpasm_asn1.content]
    mov     rcx, [rbp + PF_E1 + httpasm_asn1.content_length]
    call    ex_bits
    mov     [rbx + httpasm_x509_crl_extensions.idp_reasons], eax
    jmp     .field
.name:
    ; distributionPoint [0] EXPLICIT DistributionPointName: the certificate's field's rules
    lea     rdi, [rbp + PF_E1]
    call    ex_dp_name
    test    eax, eax
    js      .bad
    mov     [rbx + httpasm_x509_crl_extensions.idp_name_kind], eax
    mov     [rbx + httpasm_x509_crl_extensions.idp_name], rdx
    mov     [rbx + httpasm_x509_crl_extensions.idp_name_length], rcx
    jmp     .field
.fields:
    ; at most one of onlyContainsUserCerts, onlyContainsCACerts and onlyContainsAttributeCerts
    mov     eax, [rbx + httpasm_x509_crl_extensions.idp_flags]
    and     eax, HTTPASM_IDP_USER_CERTS | HTTPASM_IDP_CA_CERTS | HTTPASM_IDP_ATTRIBUTE_CERTS
    lea     ecx, [rax - 1]
    test    eax, ecx
    jnz     .bad                            ; two of them, or three
    jmp     .good
    PF_LEAVE

; -----------------------------------------------------------------------------
; int httpasm_crl_extensions(httpasm_x509_crl_extensions *x, const httpasm_crl *crl)
;   Reads every extension of a CRL httpasm_crl_read read (5.2): authorityKeyIdentifier,
;   issuerAltName, cRLNumber, deltaCRLIndicator, issuingDistributionPoint, freshestCRL and
;   authorityInfoAccess - which are present and which critical (HTTPASM_CRL_EXT_*), the others
;   counted and their critical ones apart (5.2: a CRL holding a critical extension the
;   application cannot process MUST NOT be used to determine any certificate's status - the
;   caller's decision, as the count says), each structure's place. x is written whole first
;   (idp_reasons 0x1FF: every reason, what a CRL without onlySomeReasons covers). Refuses (-1): a
;   value that is not its syntax; one extension twice; a negative CRL number or base; an issuing
;   distribution point empty, of FALSE written out, out of order or of two scopes; a freshestCRL
;   with reasons or a cRLIssuer, or in a delta CRL (5.2.6); an authorityInfoAccess with a method
;   other than id-ad-caIssuers (5.2.7); entries naming their certificate issuer in a CRL that is
;   not indirect (5.2.5, 5.3.3: only an indirect CRL's scope holds others' certificates); more than
;   HTTPASM_EXT_UNKNOWN_MAX others. crl is taken as untrusted too: its extensions field must name
;   one Extensions SEQUENCE exactly, of one extension at least. Frame: the walk's elements, its
;   cursor, the current value, the unknown identifiers seen.
; -----------------------------------------------------------------------------
XC_E1       equ 0                           ; the Extensions SEQUENCE; an Extension
XC_E2       equ 32                          ; the extnID
XC_E3       equ 64                          ; critical, extnValue
XC_CURSOR   equ 96                          ; the next Extension
XC_END      equ 104                         ; the Extensions' end
XC_VALUE    equ 112                         ; the extnValue's contents
XC_VALUE_END equ 120
XC_CRITICAL equ 128
XC_SEEN     equ 136                         ; (contents, length) of each unknown extnID read
XC_FRAME    equ XC_SEEN + 16 * HTTPASM_EXT_UNKNOWN_MAX      ; (8 mod 16: rsp 16-aligned)

global httpasm_crl_extensions:function (httpasm_crl_extensions.end - httpasm_crl_extensions)
align 16
httpasm_crl_extensions:
    EX_PROLOGUE XC_FRAME
    mov     rbx, rdi                        ; x
    mov     r15, rsi                        ; the CRL (its entries' certificate issuers, at the end)
    xor     eax, eax
    mov     ecx, httpasm_x509_crl_extensions_size / 8
    rep     stosq
    mov     dword [rbx + httpasm_x509_crl_extensions.idp_reasons], 0x1FF
    mov     rsi, [r15 + httpasm_crl.extensions]
    test    rsi, rsi
    jz      .all                            ; none (a v1 CRL, or a v2 one without [0])
    mov     rdx, [r15 + httpasm_crl.extensions_length]
    add     rdx, rsi
    EX_READ [rbp + XC_E1], rsi, rdx
    cmp     dword [rbp + XC_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    mov     rax, [rbp + XC_E1 + httpasm_asn1.length]
    cmp     rax, [r15 + httpasm_crl.extensions_length]
    jne     .bad                            ; the field names the one SEQUENCE exactly
    cmp     qword [rbp + XC_E1 + httpasm_asn1.content_length], 0
    je      .bad                            ; Extensions SIZE (1..MAX)
    mov     rax, [rbp + XC_E1 + httpasm_asn1.content]
    mov     [rbp + XC_CURSOR], rax
    add     rax, [rbp + XC_E1 + httpasm_asn1.content_length]
    mov     [rbp + XC_END], rax
.extension:
    mov     r12, [rbp + XC_CURSOR]
    cmp     r12, [rbp + XC_END]
    jae     .all
    ; Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
    EX_READ [rbp + XC_E1], r12, [rbp + XC_END]
    cmp     dword [rbp + XC_E1 + httpasm_asn1.tag], HTTPASM_ASN1_SEQUENCE
    jne     .bad
    add     r12, [rbp + XC_E1 + httpasm_asn1.length]
    mov     [rbp + XC_CURSOR], r12
    mov     r12, [rbp + XC_E1 + httpasm_asn1.content]
    mov     r13, [rbp + XC_E1 + httpasm_asn1.content_length]
    add     r13, r12
    EX_READ [rbp + XC_E2], r12, r13
    cmp     dword [rbp + XC_E2 + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    add     r12, [rbp + XC_E2 + httpasm_asn1.length]
    mov     qword [rbp + XC_CRITICAL], 0
    EX_READ [rbp + XC_E3], r12, r13
    cmp     dword [rbp + XC_E3 + httpasm_asn1.tag], HTTPASM_ASN1_BOOLEAN
    jne     .value
    mov     rax, [rbp + XC_E3 + httpasm_asn1.content]
    cmp     byte [rax], 0
    je      .bad                            ; FALSE written out: DER leaves the DEFAULT out
    mov     qword [rbp + XC_CRITICAL], 1
    add     r12, [rbp + XC_E3 + httpasm_asn1.length]
    EX_READ [rbp + XC_E3], r12, r13
.value:
    cmp     dword [rbp + XC_E3 + httpasm_asn1.tag], HTTPASM_ASN1_OCTET_STRING
    jne     .bad
    add     r12, [rbp + XC_E3 + httpasm_asn1.length]
    cmp     r12, r13
    jne     .bad
    mov     rax, [rbp + XC_E3 + httpasm_asn1.content]
    mov     [rbp + XC_VALUE], rax
    add     rax, [rbp + XC_E3 + httpasm_asn1.content_length]
    mov     [rbp + XC_VALUE_END], rax
    ; which: id-ce's 35, 18, 20, 27, 28, 46 by their last arc; authorityInfoAccess whole
    mov     rsi, [rbp + XC_E2 + httpasm_asn1.content]
    mov     rcx, [rbp + XC_E2 + httpasm_asn1.content_length]
    mov     eax, -1
    cmp     rcx, 3
    jne     .long
    cmp     word [rsi], 0x1D55              ; 55 1D
    jne     .known
    movzx   edx, byte [rsi + 2]
    mov     eax, HTTPASM_CRL_EXT_INDEX_AUTHORITY_KEY_ID
    cmp     edx, 35
    je      .known
    mov     eax, HTTPASM_CRL_EXT_INDEX_ISSUER_ALT_NAME
    cmp     edx, 18
    je      .known
    mov     eax, HTTPASM_CRL_EXT_INDEX_CRL_NUMBER
    cmp     edx, 20
    je      .known
    mov     eax, HTTPASM_CRL_EXT_INDEX_DELTA_CRL_INDICATOR
    cmp     edx, 27
    je      .known
    mov     eax, HTTPASM_CRL_EXT_INDEX_ISSUING_DISTRIBUTION_POINT
    cmp     edx, 28
    je      .known
    mov     eax, HTTPASM_CRL_EXT_INDEX_FRESHEST_CRL
    cmp     edx, 46
    je      .known
    mov     eax, -1
    jmp     .known
.long:
    mov     eax, HTTPASM_CRL_EXT_INDEX_AUTHORITY_INFO_ACCESS
    EX_OID_IS rbp + XC_E2, ex_oid_aia, 8
    je      .known
    mov     eax, -1
.known:
    test    eax, eax
    jns     .recognized
    ; another identifier: no twin among the others before it (5.2's one instance), counted, its
    ; criticality apart
    mov     r14d, [rbx + httpasm_x509_crl_extensions.unknown]
    cmp     r14d, HTTPASM_EXT_UNKNOWN_MAX
    jae     .bad                            ; past the bound: refused (a resource limit)
    mov     r8, [rbp + XC_E2 + httpasm_asn1.content]
    mov     r9, [rbp + XC_E2 + httpasm_asn1.content_length]
    EX_SEEN [rbp + XC_SEEN], r14d, r8, r9
    je      .bad                            ; the same extension twice
    mov     [rdi], r8                       ; (rdi: the next free pair)
    mov     [rdi + 8], r9
    inc     dword [rbx + httpasm_x509_crl_extensions.unknown]
    mov     rax, [rbp + XC_CRITICAL]
    add     [rbx + httpasm_x509_crl_extensions.unknown_critical], eax
    jmp     .extension
.recognized:
    ; one the library knows: its bit, set once
    mov     r14d, eax
    mov     ecx, [rbx + httpasm_x509_crl_extensions.present]
    bts     ecx, eax
    jc      .bad                            ; the same extension twice
    mov     [rbx + httpasm_x509_crl_extensions.present], ecx
    cmp     qword [rbp + XC_CRITICAL], 0
    je      .parse
    mov     ecx, [rbx + httpasm_x509_crl_extensions.critical]
    bts     ecx, eax
    mov     [rbx + httpasm_x509_crl_extensions.critical], ecx
.parse:
    mov     rdi, rbx
    mov     rsi, [rbp + XC_VALUE]
    mov     rdx, [rbp + XC_VALUE_END]
    mov     rcx, [rbp + XC_CRITICAL]
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_AUTHORITY_KEY_ID
    je      .aki
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_ISSUER_ALT_NAME
    je      .ian
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_CRL_NUMBER
    je      .number
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_DELTA_CRL_INDICATOR
    je      .delta
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_ISSUING_DISTRIBUTION_POINT
    je      .idp
    cmp     r14d, HTTPASM_CRL_EXT_INDEX_FRESHEST_CRL
    je      .freshest
    ; authorityInfoAccess (5.2.7): id-ad-caIssuers alone
    mov     r8d, httpasm_x509_crl_extensions.authority_info_access
    call    ex_p_access
    test    edx, 2
    jnz     .bad                            ; another access method
    jmp     .parsed
.aki:
    mov     r8d, httpasm_x509_crl_extensions.authority_key_id
    call    ex_p_aki
    jmp     .parsed
.ian:
    mov     r8d, httpasm_x509_crl_extensions.issuer_alt_names
    call    ex_p_alt_names
    jmp     .parsed
.number:
    mov     r8d, httpasm_x509_crl_extensions.crl_number
    call    ex_p_number
    jmp     .parsed
.delta:
    mov     r8d, httpasm_x509_crl_extensions.base_crl_number
    call    ex_p_number
    jmp     .parsed
.idp:
    call    ex_p_idp
    jmp     .parsed
.freshest:
    mov     r8d, httpasm_x509_crl_extensions.freshest_crl
    call    ex_p_points
    test    edx, edx
    jnz     .bad                            ; 5.2.6: reasons and cRLIssuer omitted
.parsed:
    test    eax, eax
    jnz     .bad
    jmp     .extension
.all:
    ; 5.2.6: no freshestCRL in a delta CRL
    mov     eax, [rbx + httpasm_x509_crl_extensions.present]
    and     eax, HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR | HTTPASM_CRL_EXT_FRESHEST_CRL
    cmp     eax, HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR | HTTPASM_CRL_EXT_FRESHEST_CRL
    je      .bad
    ; entries naming their certificate issuer: an indirect CRL's alone (5.2.5, 5.3.3)
    cmp     dword [r15 + httpasm_crl.entry_issuers], 0
    je      .good
    test    dword [rbx + httpasm_x509_crl_extensions.idp_flags], HTTPASM_IDP_INDIRECT
    jz      .bad
.good:
    xor     eax, eax
.out:
    EX_EPILOGUE XC_FRAME
.bad:
    mov     eax, -1
    jmp     .out
.end:
