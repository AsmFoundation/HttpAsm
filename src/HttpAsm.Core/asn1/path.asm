; =============================================================================
; asn1/path.asm - path validation (M3 step 6c): RFC 5280 6.1's algorithm over a prospective
; certification path - a trust anchor (asn1/store.asm's, its certificate read and its key
; prepared) and the certificates below it, end entity last - with RFC 9618's policy graph in
; place of 6.1's policy tree, and the practice of validators where RFC 5280 leaves a choice.
;
; The order of the path: the caller's array is TLS's (certificates[0] the end entity, each
; issued by the next, certificates[count - 1] issued by the anchor); RFC 5280 numbers it the
; other way (certificate 1 issued by the anchor, certificate n the end entity). Here k is the
; array's index and i = n - k is RFC 5280's; the work header keeps i (PW_I) for the policy
; graph, whose depths are i.
;
; Name constraints. RFC 5280 keeps permitted_subtrees as an intersection and excluded_subtrees
; as a union over the CAs above a certificate. The same verdict comes from holding each
; certificate's names to each CA above it in turn (a name inside every CA's permitted subtrees
; of its form, outside every CA's excluded ones): that is what is done (pv_names_all), so no set
; of subtrees is ever built - the extensions' DER is walked where it lies. The forms compared:
; dNSName (labels added on the left; a leading "." for names below the base only; ASCII case
; ignored), rfc822Name (a mailbox, a host, or a domain below a leading "."), the URI's host (a
; host, or below a leading "."; under URI constraints a URI whose host is no domain name - no
; authority, an IP literal, an IPv4 address - refuses its certificate, as 4.2.1.10 has it),
; iPAddress (the base's mask over both; the families must agree) and directoryName (the
; base's RDNs begin the name's: their canonical forms, httpasm_name_canonical, compared as
; octets - RFC 5280 7.1's comparison, RDN by RDN). A base of no octets admits every name of its
; form. The work is bounded over the whole path by PV_COMPARES_MAX (2^20): (6g) before a
; certificate's names are walked under a CA's constraints, the pair is charged its names (its
; subject, the subject's attributes and its subjectAltName's entries: pv_name_count) times the
; CA's subtrees (permitted and excluded), and a path whose charges pass the bound is WORK at once,
; before any comparison - OpenSSL's NAME_CONSTRAINTS_check rule and bound. Each name walks every
; subtree of the lists its form appears in, compared or not, so the product bounds the walk
; itself; the comparisons, a part of it, are still counted against the same bound (6c's count,
; which the charges now keep from ever passing it). A certificate of many names under a CA of
; many subtrees cannot make the work quadratic in the input without bound - nor spend the
; bound's million comparisons to find that out (x509-limbo's nc-dos cases: 29 ms each before).
;
; Policies (RFC 9618 5). A node is { valid_policy, flags, the mappings that give its
; expected_policy_set }: its expected_policy_set is {valid_policy}, or (PNF_MAPPED) the
; subjectDomainPolicies its certificate's policyMappings pair with its valid_policy - computed
; from the mappings' DER when asked, never stored as a set. Its parents are not stored either:
; a node made with no parent but the anyPolicy node above carries PNF_VIA_ANY (6.1.3 (d)(1)(ii),
; 6.1.4 (b)(1)), and every other node's parents are, by RFC 9618's construction, exactly the
; nodes of the depth above whose expected_policy_set holds its valid_policy - which pv_has_child
; asks when it prunes. The nodes of a depth are contiguous in the pool (every node is made while
; its certificate is processed), so a depth is a range: PW_LEVELS holds each one's first node and
; count. HTTPASM_PATH_POLICY_NODES bounds the pool (RFC 9618 6.3's "Limit Policy Tree Size", on a
; graph that is already linear in the input).
;
; Beyond RFC 5280 6.1 (each documented in httpasm.h): the anchor's own validity,
; basicConstraints, keyUsage, name constraints, extKeyUsage and critical extensions are held
; (unless HTTPASM_PATH_ANCHOR_AS_GIVEN); a CA's extKeyUsage restricts the purpose below it; a
; certificate twice in the path refuses it; the anchor's own certificate at the top of the path
; (its DER the anchor's: a self-issued certificate trusted as itself) is not verified - its
; signature begins the path (RFC 9846 4.5.1.2), so a root self-signed under SHA-1 is still an
; anchor of itself. And M3 step 6g's, from x509-limbo's cases: every key
; of the path is one the library takes, no RSA key under 2048 bits - the anchor's, a CA's, the
; end entity's (pv_key_size); a dNSName or rfc822Name under constraints of its form must be a
; name of that form, a dNSName's trailing "." left out as identity matching leaves it out
; (pv_name_form: the same name both judge); HTTPASM_PATH_DEPTH bounds the intermediates; and
; HTTPASM_PATH_STRICT holds every certificate, the anchor's too, to RFC 5280's profile
; (pv_strict: HTTPASM_PATH_ERROR_PROFILE). Certificates are public: nothing here is constant
; time.
;
; Revocation (M3 step 7a): with options->revocation, 6.1.3 (a)(3) by RFC 5280 6.3's CRL
; processing (asn1/revocation.asm, through pv_revocation): a CA's status while its issuer's key
; is still the working key - before 6.1.4 replaces it - so the CRLs its issuer signed are
; verified by the key this very path proves (6.3.3 (f): the same anchor, by construction); the
; end entity's after its other checks, before the policy set's verdict (the signature
; verifications a CRL costs come last). The anchor's own certificate at the top of a path is not
; judged (CSF_ANCHOR_OWN: an anchor is trusted as given, revoked by its removal).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "asn1/revocation.inc"

extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_public_key_read
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern httpasm_general_name_read
extern httpasm_general_subtree_read
extern httpasm_policy_read
extern httpasm_policy_mapping_read
extern httpasm_certificate_verify           ; asn1/certsig.asm
extern httpasm_name_equal                   ; asn1/x500.asm
extern httpasm_name_canonical
extern httpasm_asn1_read                    ; asn1/asn1.asm
extern ha_identity_name                     ; asn1/identity.asm (6g: the names constraints judge)
extern ha_revocation_check                  ; asn1/revocation.asm (7a: RFC 5280 6.3)
extern ha_revocation_args                   ; (7b: the OCSP responses' block, an argument)

PV_CANON_MAX        equ 8192                ; a name's canonical form at most (longer: WORK)
PV_COMPARES_MAX     equ 1 << 20             ; (name, subtree) pairs charged, and comparisons made, a path
PV_KEY_CERT_SIGN    equ 1 << 5              ; keyUsage's keyCertSign (bit 5: RFC 5280 4.2.1.3)
PV_RSA_MIN          equ 2048                ; (6g) the fewest bits an RSA key of a path may have
PV_SERIAL_MAX       equ 20                  ; (6g) a serialNumber's octets at most (4.1.2.2)
PV_LOCAL_MAX        equ 64                  ; (6g) a mailbox's local part at most (RFC 5321 4.5.3.1.1)
PV_SMTP             equ 0x100               ; (10a) a mode above the forms' numbers: with
                                            ; HTTPASM_GN_RFC822, an SmtpUTF8Mailbox's domain held
                                            ; to the rfc822Name bases (RFC 9598 6: pv_smtp_match)
PSF_ISSUES          equ 1                   ; (6g) pv_strict: the certificate issues (a CA of the path, the anchor)
PSF_SELF_ISSUED     equ 2                   ; its issuer and subject the same name (6.1's self-issued)
PSF_ANCHOR          equ 4                   ; the anchor's own: its serialNumber and authorityKeyIdentifier not judged
PV_KEY_SLOT         equ (httpasm_public_key_size + 63) & ~63

; ---- the work header (W: the caller's room aligned up to 64)
PW_RESULT       equ 0                       ; httpasm_path_result *
PW_ANCHOR       equ 8                       ; const httpasm_trust_anchor *
PW_CERTS        equ 16                      ; the certificates' pointers
PW_LENGTHS      equ 24                      ; their lengths
PW_COUNT        equ 32                      ; n
PW_OPTIONS      equ 40                      ; const httpasm_path_options *
PW_TIME         equ 48                      ; options->time
PW_FLAGS        equ 56                      ; (dword) options->flags
PW_PURPOSE      equ 60                      ; (dword) options->purpose
PW_EXPLICIT     equ 64                      ; RFC 5280 6.1.2 (d) explicit_policy
PW_INHIBIT_ANY  equ 72                      ; (e) inhibit_anyPolicy
PW_MAPPING      equ 80                      ; (f) policy_mapping
PW_MAX_LENGTH   equ 88                      ; (k) max_path_length
PW_KEY          equ 96                      ; (h) the working public key (the anchor's, then a slot)
PW_ISSUER       equ 104                     ; (j) working_issuer_name
PW_ISSUER_LEN   equ 112
PW_SPARE_KEY    equ 120                     ; the key slot the next CA's key is read into
PW_COMPARES     equ 128                     ; name-constraint comparisons so far
PW_NODE_COUNT   equ 136                     ; policy nodes made
PW_GRAPH        equ 144                     ; 1 while valid_policy_graph is not NULL
PW_SLOTS        equ 152                     ; the certificates' slots
PW_KEYS         equ 160                     ; the two key slots
PW_CANON_A      equ 168                     ; scratch: a name's canonical form
PW_CANON_B      equ 176                     ; scratch: a base's
PW_NODES        equ 184                     ; the policy nodes' pool
PW_OUT          equ 192                     ; the policy set's entries (httpasm_path_policy)
PW_I            equ 200                     ; RFC 5280's i of the certificate being processed
PW_USER_ANY     equ 208                     ; 1 when user-initial-policy-set is any-policy
PW_LEVELS       equ 216                     ; per depth 0..n: (dword) first node, (dword) count
PW_DEPTH_LEFT   equ 480                     ; (6g) HTTPASM_PATH_DEPTH: the logical intermediates left
PW_PAIRS        equ 488                     ; (6g) (name, subtree) pairs charged so far (pv_names)
PW_REV_KEY      equ 496                     ; (7a) the third key slot: an indirect CRL issuer's key
PW_SIZE         equ 512                     ; (216 + 33 x 8 = 480, then PW_DEPTH_LEFT, PW_PAIRS and
                                            ; PW_REV_KEY: 504)

; ---- a certificate's slot (slot k for certificates[k])
CS_CERT         equ 0                       ; httpasm_certificate (152)
CS_EXT          equ 152                     ; httpasm_x509_extensions (320)
CS_FLAGS        equ 472                     ; CSF_*
CS_SIZE         equ 512
CS_SHIFT        equ 9                       ; log2(CS_SIZE)
CSF_SELF_ISSUED equ 1                       ; its issuer is its subject (7.1's comparison)
CSF_ANCHOR_OWN  equ 2                       ; (7a) the anchor's own certificate at the top of the
                                            ; path: its signature not verified, its revocation
                                            ; not judged


; ---- a policy node (RFC 9618 5)
PN_OID          equ 0                       ; valid_policy: an OID's contents
PN_OID_LEN      equ 8                       ; (dword)
PN_FLAGS        equ 12                      ; (dword) PNF_*
PN_MAP          equ 16                      ; PNF_MAPPED: its certificate's policyMappings contents
PN_MAP_LEN      equ 24
PN_SIZE         equ 32
PN_SHIFT        equ 5
PNF_ANY         equ 1                       ; valid_policy anyPolicy (its expected set {anyPolicy})
PNF_MAPPED      equ 2                       ; expected_policy_set: its mappings' subject domains
PNF_VIA_ANY     equ 4                       ; its one parent: the anyPolicy node above
PNF_DELETED     equ 8                       ; pruned, or deleted by 6.1.4 (b)(2)

; the room httpasm_path_work names, but for the certificates' slots
PV_FIXED        equ 64 + PW_SIZE + 3 * PV_KEY_SLOT + 2 * PV_CANON_MAX + HTTPASM_PATH_POLICY_NODES * (PN_SIZE + httpasm_path_policy_size)

section .rodata
pv_any_policy:      db 0x55, 0x1D, 0x20, 0x00                              ; anyPolicy (2.5.29.32.0)
pv_email_address:   db 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01  ; emailAddress (1.2.840.113549.1.9.1)
pv_smtp_utf8:       db 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x08, 0x09      ; SmtpUTF8Mailbox (1.3.6.1.5.5.7.8.9)
; (6g) RFC 5321 4.1.2's atext as a bitmap of the 128 ASCII octets (octet c's bit c mod 8 in octet
; c / 8): letters, digits and ! # $ % & ' * + - / = ? ^ _ ` { | } ~ - 81 of them
pv_atext:           db 0x00, 0x00, 0x00, 0x00, 0xFA, 0xAC, 0xFF, 0xA3, 0xFE, 0xFF, 0xFF, 0xC7, 0xFF, 0xFF, 0xFF, 0x7F

section .text

; (7a) asn1/revocation.asm reads the slots of the CAs above a certificate (an indirect CRL's issuer):
; asn1/revocation.inc's slot layout must be this file's CS_*, checked when the file assembles (a
; negative count refuses it; true emits nothing - a %if could not see the equs in the coverage
; build's preprocess-only pass).
    times -((CS_SIZE != HA_RV_SLOT) | (CS_CERT != HA_RV_SLOT_CERT) | (CS_EXT != HA_RV_SLOT_EXT)) db 0

; -----------------------------------------------------------------------------
; size_t httpasm_path_work(size_t count)
;   The work room httpasm_path_validate needs for a path of count certificates: the header, a
;   slot a certificate (its parts and extensions, read in place), three key slots (the working
;   key, the next CA's, and (7a) an indirect CRL issuer's), two canonical names' scratch, the
;   policy pool and the policy set's entries, and 64 octets to align the start. SIZE_MAX past
;   HTTPASM_PATH_MAX.
;   Clobbers the flags.
; -----------------------------------------------------------------------------
global httpasm_path_work:function (httpasm_path_work.end - httpasm_path_work)
align 16
httpasm_path_work:
    mov     rax, -1
    cmp     rdi, HTTPASM_PATH_MAX
    ja      .out
    mov     rax, rdi
    shl     rax, CS_SHIFT
    add     rax, PV_FIXED
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_path_validate(httpasm_path_result *result, const httpasm_trust_anchor *anchor,
;                           const uint8_t *const *certificates, const size_t *lengths,
;                           size_t count, const httpasm_path_options *options, void *work,
;                           size_t work_size)
;   RFC 5280 6.1 (see this file's header and httpasm.h). Returns 0 (valid), -1 (result->error
;   and ->index say why and where), -2 (the room or an argument: nothing read).
;   Registers through the path: rbx = W, r15 = result, r14 = the index an error names (k, or
;   count for the anchor), r13 = the certificate's slot.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PV_FRAME        equ 8                       ; 6 pushes + 8: rsp 16-aligned at the calls
PV_ARG_WORK     equ PV_FRAME + 56           ; the stack's arguments: 6 pushes, the return address
PV_ARG_SIZE     equ PV_FRAME + 64

global httpasm_path_validate:function (httpasm_path_validate.end - httpasm_path_validate)
align 16
httpasm_path_validate:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PV_FRAME
    mov     eax, -2
    test    rdi, rdi
    jz      .return                         ; no result to answer in
    mov     r15, rdi
    xor     eax, eax
    mov     [r15], rax                      ; the result whole: error 0, no set ...
    mov     [r15 + 8], rax
    mov     [r15 + 16], rax
    mov     [r15 + 24], rax
    mov     dword [r15 + httpasm_path_result.index], -1
    mov     dword [r15 + httpasm_path_result.ocsp], -2     ; (7c) the end entity not judged yet
    ; the path's length first: none (whose arrays may well be NULL: nothing to point at), or past
    ; the bound, is the path's own failure
    test    r8, r8
    jz      .length
    cmp     r8, HTTPASM_PATH_MAX
    ja      .length
    ; what the caller owes: a NULL argument or a room too small is -2, nothing read
    test    rsi, rsi
    jz      .no_work
    test    rdx, rdx
    jz      .no_work
    test    rcx, rcx
    jz      .no_work
    test    r9, r9
    jz      .no_work
    mov     r10, [rsp + PV_ARG_WORK]
    test    r10, r10
    jz      .no_work
    mov     rax, r8
    shl     rax, CS_SHIFT
    add     rax, PV_FIXED
    cmp     [rsp + PV_ARG_SIZE], rax
    jb      .no_work
    lea     rbx, [r10 + 63]
    and     rbx, -64                        ; W
    mov     [rbx + PW_RESULT], r15
    mov     [rbx + PW_ANCHOR], rsi
    mov     [rbx + PW_CERTS], rdx
    mov     [rbx + PW_LENGTHS], rcx
    mov     [rbx + PW_COUNT], r8
    mov     [rbx + PW_OPTIONS], r9
    mov     rax, [r9 + httpasm_path_options.time]
    mov     [rbx + PW_TIME], rax
    mov     eax, [r9 + httpasm_path_options.flags]
    mov     [rbx + PW_FLAGS], eax
    mov     eax, [r9 + httpasm_path_options.purpose]
    mov     [rbx + PW_PURPOSE], eax
    ; (6g) HTTPASM_PATH_DEPTH: options->depth logical intermediates at most, counted down the
    ; path (a self-issued certificate is none: .depth below)
    mov     eax, [r9 + httpasm_path_options.depth]
    mov     [rbx + PW_DEPTH_LEFT], rax
    ; the room's regions after the header
    lea     rax, [rbx + PW_SIZE]
    mov     [rbx + PW_SLOTS], rax
    mov     rcx, r8
    shl     rcx, CS_SHIFT
    add     rax, rcx
    mov     [rbx + PW_KEYS], rax
    mov     [rbx + PW_SPARE_KEY], rax       ; the first CA's key goes into slot 0
    add     rax, 2 * PV_KEY_SLOT
    mov     [rbx + PW_REV_KEY], rax         ; (7a) the third: an indirect CRL issuer's key
    add     rax, PV_KEY_SLOT
    mov     [rbx + PW_CANON_A], rax
    add     rax, PV_CANON_MAX
    mov     [rbx + PW_CANON_B], rax
    add     rax, PV_CANON_MAX
    mov     [rbx + PW_NODES], rax
    add     rax, HTTPASM_PATH_POLICY_NODES * PN_SIZE
    mov     [rbx + PW_OUT], rax
    ; the caller's user-initial-policy-set: OBJECT IDENTIFIERs alone (else -2)
    call    pv_user_policies
    test    eax, eax
    jnz     .no_work
    ; (7b) the revocation block's OCSP responses: within the bound, their arrays given (else -2)
    mov     rdi, [rbx + PW_OPTIONS]
    call    ha_revocation_args
    test    eax, eax
    jnz     .no_work

    ; ---- RFC 5280 6.1.2: explicit_policy, inhibit_anyPolicy and policy_mapping n + 1 each, or
    ; 0 when the initial inputs (e)-(g) say so; max_path_length n
    mov     r8, [rbx + PW_COUNT]
    lea     rax, [r8 + 1]
    xor     ecx, ecx
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_EXPLICIT_POLICY
    mov     rdx, rax
    cmovnz  rdx, rcx
    mov     [rbx + PW_EXPLICIT], rdx
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_INHIBIT_MAPPING
    mov     rdx, rax
    cmovnz  rdx, rcx
    mov     [rbx + PW_MAPPING], rdx
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_INHIBIT_ANY_POLICY
    mov     rdx, rax
    cmovnz  rdx, rcx
    mov     [rbx + PW_INHIBIT_ANY], rdx
    mov     [rbx + PW_MAX_LENGTH], r8
    mov     qword [rbx + PW_COMPARES], 0
    mov     qword [rbx + PW_PAIRS], 0
    ; the working key and issuer name: the anchor's
    mov     rsi, [rbx + PW_ANCHOR]
    lea     rax, [rsi + httpasm_trust_anchor.key]
    mov     [rbx + PW_KEY], rax
    mov     rax, [rsi + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    mov     [rbx + PW_ISSUER], rax
    mov     rax, [rsi + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    mov     [rbx + PW_ISSUER_LEN], rax
    ; valid_policy_graph: one node at depth 0, anyPolicy
    mov     rdi, [rbx + PW_NODES]
    lea     rax, [rel pv_any_policy]
    mov     [rdi + PN_OID], rax
    mov     dword [rdi + PN_OID_LEN], 4
    mov     dword [rdi + PN_FLAGS], PNF_ANY
    mov     qword [rdi + PN_MAP], 0
    mov     qword [rdi + PN_MAP_LEN], 0
    mov     qword [rbx + PW_NODE_COUNT], 1
    mov     dword [rbx + PW_LEVELS], 0
    mov     dword [rbx + PW_LEVELS + 4], 1
    mov     qword [rbx + PW_GRAPH], 1

    ; ---- 6.1: no certificate twice in the path (the same octets: a twin read apart would be
    ; the same certificate). n <= 32: at most 496 pairs, compared only when their lengths agree.
    xor     r12d, r12d                      ; a
.twin_a:
    lea     r14, [r12 + 1]                  ; b: the later one is the one named
.twin_b:
    cmp     r14, [rbx + PW_COUNT]
    jae     .twin_next
    mov     rax, [rbx + PW_LENGTHS]
    mov     rcx, [rax + r12 * 8]
    cmp     rcx, [rax + r14 * 8]
    jne     .twin_other
    test    rcx, rcx
    jz      .twin_other                     ; (no octets: no certificate - its read refuses it)
    mov     rax, [rbx + PW_CERTS]
    mov     rsi, [rax + r12 * 8]
    mov     rdi, [rax + r14 * 8]
    repe    cmpsb
    je      .duplicate
.twin_other:
    inc     r14
    jmp     .twin_b
.twin_next:
    inc     r12
    cmp     r12, [rbx + PW_COUNT]
    jb      .twin_a

    ; ---- (6g) the anchor's key, as given or not (it verifies the path's first signature): no
    ; RSA key under PV_RSA_MIN bits (the store read it whole: its kind is one the library takes)
    mov     r14, [rbx + PW_COUNT]           ; the anchor's index: count
    mov     rdi, [rbx + PW_ANCHOR]
    lea     rdi, [rdi + httpasm_trust_anchor.key]
    call    pv_key_size
    test    eax, eax
    jnz     .fail

    ; ---- the anchor's own constraints (RFC 5937's, as validators apply them): its validity, a
    ; CA by basicConstraints when it has the extension (its pathLenConstraint counts from here),
    ; keyCertSign when it has keyUsage, no critical extension the library does not process, the
    ; purpose; its name constraints join the CAs' (pv_names_all)
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_ANCHOR_AS_GIVEN
    jnz     .path
    mov     r12, [rbx + PW_ANCHOR]
    mov     rax, [rbx + PW_TIME]
    cmp     rax, [r12 + httpasm_trust_anchor.certificate + httpasm_certificate.not_before]
    jl      .not_yet_valid
    cmp     rax, [r12 + httpasm_trust_anchor.certificate + httpasm_certificate.not_after]
    jg      .expired
    cmp     dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.unknown_critical], 0
    jne     .critical
    ; (6g) HTTPASM_PATH_STRICT: RFC 5280's profile on the anchor's certificate - one that issues
    ; (the path's first certificate); its serialNumber and authorityKeyIdentifier aside
    ; (PSF_ANCHOR): neither has a part in validating with it - an anchor is trusted as given
    ; (6.1.1 (d)) and revoked by its removal, never by serial (real anchors break both: Starfield
    ; Root G2's serial is 0; x509-limbo's cve-2024-0567 trusts a cross-signed root without one)
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_STRICT
    jz      .anchor_ca
    mov     edx, PSF_ISSUES | PSF_ANCHOR
    lea     rdi, [r12 + httpasm_trust_anchor.certificate]
    lea     rsi, [r12 + httpasm_trust_anchor.extensions]
    call    pv_strict
    test    eax, eax
    jnz     .fail
.anchor_ca:
    test    dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.present], HTTPASM_EXT_BASIC_CONSTRAINTS
    jz      .anchor_usage
    cmp     dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.ca], 1
    jne     .not_ca
    movsxd  rax, dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.path_length]
    test    rax, rax
    js      .anchor_usage                   ; (-1: no pathLenConstraint)
    cmp     rax, [rbx + PW_MAX_LENGTH]
    jae     .anchor_usage
    mov     [rbx + PW_MAX_LENGTH], rax
.anchor_usage:
    test    dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .anchor_purpose
    test    dword [r12 + httpasm_trust_anchor.extensions + httpasm_x509_extensions.key_usage], PV_KEY_CERT_SIGN
    jz      .key_usage
.anchor_purpose:
    lea     rdi, [r12 + httpasm_trust_anchor.extensions]
    call    pv_purpose
    test    eax, eax
    jnz     .fail

    ; ---- the path: from the certificate the anchor issued (k = n - 1, i = 1) down to the end
    ; entity (k = 0, i = n)
.path:
    mov     r14, [rbx + PW_COUNT]
    dec     r14
.certificate:
    mov     rax, [rbx + PW_COUNT]
    sub     rax, r14
    mov     [rbx + PW_I], rax               ; i = n - k
    mov     r13, r14
    shl     r13, CS_SHIFT
    add     r13, [rbx + PW_SLOTS]
    ; read: its parts, and its extensions under the profile's rules
    mov     rax, [rbx + PW_CERTS]
    mov     rsi, [rax + r14 * 8]
    mov     rax, [rbx + PW_LENGTHS]
    mov     rdx, [rax + r14 * 8]
    lea     rdi, [r13 + CS_CERT]
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .malformed
    lea     rdi, [r13 + CS_EXT]
    lea     rsi, [r13 + CS_CERT]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .malformed
    mov     dword [r13 + CS_FLAGS], 0
    test    dword [r13 + CS_CERT + httpasm_certificate.flags], HTTPASM_CERTIFICATE_UNSIGNED
    jnz     .unsigned                       ; (RFC 9925 4: never in a path)
    ; 6.1.3 (a)(4): its issuer is the name above it (7.1's comparison)
    mov     rdi, [r13 + CS_CERT + httpasm_certificate.issuer]
    mov     rsi, [r13 + CS_CERT + httpasm_certificate.issuer_length]
    mov     rdx, [rbx + PW_ISSUER]
    mov     rcx, [rbx + PW_ISSUER_LEN]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .issuer
    ; (a)(1): the key above it made its signature - unless it is the anchor's own certificate at
    ; the top of the path (its DER the anchor's, octet for octet: a self-issued certificate the
    ; store holds, trusted as itself - chain.asm's chain of one - or a root a caller put above
    ; its path). Its signature begins the path rather than continuing it: an anchor is trusted as
    ; given (RFC 5280 6.1.1 (d)), and certificates that are trust anchors are not validated as
    ; part of the chain and may be signed with any algorithm (RFC 9846 4.5.1.2) - the system
    ; bundle's roots self-signed under SHA-1 (6g: ACCVRAIZ1, Certum Trusted Network CA, TWCA
    ; Root Certification Authority) are such anchors. Its other checks stay its own.
    lea     rax, [r14 + 1]
    cmp     rax, [rbx + PW_COUNT]
    jne     .verify                         ; below the top: the key of a CA of the path signed it
    mov     rax, [rbx + PW_ANCHOR]
    mov     rcx, [rax + httpasm_trust_anchor.der_length]
    mov     rdx, [rbx + PW_LENGTHS]
    cmp     rcx, [rdx + r14 * 8]
    jne     .verify                         ; (most tops: another length)
    mov     rdi, [rax + httpasm_trust_anchor.der]
    mov     rdx, [rbx + PW_CERTS]
    mov     rsi, [rdx + r14 * 8]
    repe    cmpsb                           ; (an anchor's DER is never empty: rcx > 0)
    jne     .verify
    ; (7a) the anchor's own: its revocation is not judged either (pv_revocation)
    or      dword [r13 + CS_FLAGS], CSF_ANCHOR_OWN
    jmp     .verified
.verify:
    lea     rdi, [r13 + CS_CERT]
    mov     rsi, [rbx + PW_KEY]
    call    httpasm_certificate_verify
    cmp     eax, -4
    je      .algorithm
    test    eax, eax
    jnz     .signature
.verified:
    ; (a)(2): the time within its validity (both bounds included)
    mov     rax, [rbx + PW_TIME]
    cmp     rax, [r13 + CS_CERT + httpasm_certificate.not_before]
    jl      .not_yet_valid
    cmp     rax, [r13 + CS_CERT + httpasm_certificate.not_after]
    jg      .expired
    ; 6.1.4 (o), 6.1.5 (f): a critical extension the library does not process refuses it (4.2)
    cmp     dword [r13 + CS_EXT + httpasm_x509_extensions.unknown_critical], 0
    jne     .critical
    ; self-issued: its issuer and subject the same name (what (b), (c), (h) and (l) ask)
    mov     rdi, [r13 + CS_CERT + httpasm_certificate.issuer]
    mov     rsi, [r13 + CS_CERT + httpasm_certificate.issuer_length]
    mov     rdx, [r13 + CS_CERT + httpasm_certificate.subject]
    mov     rcx, [r13 + CS_CERT + httpasm_certificate.subject_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .issued
    or      dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
.issued:
    ; (6g) HTTPASM_PATH_STRICT: RFC 5280's profile on this certificate - one that issues when it
    ; is above the end entity (k > 0)
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_STRICT
    jz      .strict_done
    xor     edx, edx
    test    r14, r14
    setnz   dl                              ; PSF_ISSUES
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jz      .strict_call
    or      edx, PSF_SELF_ISSUED
.strict_call:
    lea     rdi, [r13 + CS_CERT]
    lea     rsi, [r13 + CS_EXT]
    call    pv_strict
    test    eax, eax
    jnz     .fail
.strict_done:
    ; a certificate that issues another: 6.1.4 (k)-(n), and the purpose's chaining
    test    r14, r14
    jz      .names
    call    pv_ca
    test    eax, eax
    jnz     .fail
    ; (6g) HTTPASM_PATH_DEPTH: an intermediate that is not self-issued counts against the
    ; bound (a key rollover's self-issued certificate is no logical intermediate: x509-limbo's
    ; max_chain_depth, as max_path_length's own 6.1.4 (l)); past it, the path's LENGTH
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_DEPTH
    jz      .depth
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jnz     .depth
    cmp     qword [rbx + PW_DEPTH_LEFT], 0
    je      .too_deep
    dec     qword [rbx + PW_DEPTH_LEFT]
.depth:
    ; 6.1.3 (b), (c): its names within every CA's constraints above it - skipped for a
    ; self-issued certificate that is not the end entity
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jnz     .policies
.names:
    call    pv_names_all
    test    eax, eax
    jnz     .fail
.policies:
    ; (d)-(f): its policies in the graph; explicit_policy or a graph
    call    pv_policy_cert
    test    eax, eax
    jnz     .fail
    test    r14, r14
    jz      .wrap_up
    ; (7a) (a)(3): a CA's revocation, while the working key is still its issuer's (the CRLs its
    ; issuer signed verify with it: 6.3.3 (f), the path's own anchor)
    call    pv_revocation
    test    eax, eax
    jnz     .fail

    ; ---- 6.1.4: the preparation for certificate i + 1
    ; (b): its policy mappings
    call    pv_policy_map
    test    eax, eax
    jnz     .fail
    ; (c)-(f): its subject the working issuer name, its key the working key (read into the
    ; spare slot, which then swaps with the key it replaces)
    mov     rax, [r13 + CS_CERT + httpasm_certificate.subject]
    mov     [rbx + PW_ISSUER], rax
    mov     rax, [r13 + CS_CERT + httpasm_certificate.subject_length]
    mov     [rbx + PW_ISSUER_LEN], rax
    mov     rdi, [rbx + PW_SPARE_KEY]
    mov     rsi, [r13 + CS_CERT + httpasm_certificate.spki]
    mov     rdx, [r13 + CS_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .key
    ; (6g) no RSA key under PV_RSA_MIN bits verifies the next certificate's signature
    mov     rdi, [rbx + PW_SPARE_KEY]
    call    pv_key_size
    test    eax, eax
    jnz     .fail
    mov     rax, [rbx + PW_SPARE_KEY]
    mov     [rbx + PW_KEY], rax
    mov     rcx, [rbx + PW_KEYS]
    lea     rdx, [rcx + PV_KEY_SLOT]
    cmp     rax, rcx
    cmove   rcx, rdx                        ; the other slot is the next spare
    mov     [rbx + PW_SPARE_KEY], rcx
    ; (h): not self-issued - explicit_policy, policy_mapping and inhibit_anyPolicy each one less
    ; (none below 0)
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jnz     .constraints
    xor     eax, eax
    cmp     qword [rbx + PW_EXPLICIT], 0
    setne   al
    sub     [rbx + PW_EXPLICIT], rax
    cmp     qword [rbx + PW_MAPPING], 0
    setne   al
    sub     [rbx + PW_MAPPING], rax
    cmp     qword [rbx + PW_INHIBIT_ANY], 0
    setne   al
    sub     [rbx + PW_INHIBIT_ANY], rax
.constraints:
    ; (i): policyConstraints' requireExplicitPolicy and inhibitPolicyMapping, each when present
    ; and less than its variable; (j): inhibitAnyPolicy the same (-1: absent)
    movsxd  rax, dword [r13 + CS_EXT + httpasm_x509_extensions.require_explicit_policy]
    test    rax, rax
    js      .no_require
    cmp     rax, [rbx + PW_EXPLICIT]
    jae     .no_require
    mov     [rbx + PW_EXPLICIT], rax
.no_require:
    movsxd  rax, dword [r13 + CS_EXT + httpasm_x509_extensions.inhibit_policy_mapping]
    test    rax, rax
    js      .no_inhibit_mapping
    cmp     rax, [rbx + PW_MAPPING]
    jae     .no_inhibit_mapping
    mov     [rbx + PW_MAPPING], rax
.no_inhibit_mapping:
    movsxd  rax, dword [r13 + CS_EXT + httpasm_x509_extensions.inhibit_any_policy]
    test    rax, rax
    js      .next_certificate
    cmp     rax, [rbx + PW_INHIBIT_ANY]
    jae     .next_certificate
    mov     [rbx + PW_INHIBIT_ANY], rax
.next_certificate:
    dec     r14
    jmp     .certificate

    ; ---- 6.1.5: the end entity's wrap-up
.wrap_up:
    ; (6g) the end entity's key: of a kind the library reads - what it verifies with (a TLS
    ; peer's CertificateVerify, a delegation) - and no RSA key under PV_RSA_MIN bits. Read into
    ; the spare slot: the working key, its issuer's, is spent
    mov     rdi, [rbx + PW_SPARE_KEY]
    mov     rsi, [r13 + CS_CERT + httpasm_certificate.spki]
    mov     rdx, [r13 + CS_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .key
    mov     rdi, [rbx + PW_SPARE_KEY]
    call    pv_key_size
    test    eax, eax
    jnz     .fail
    ; (a) explicit_policy one less when not 0; (b) requireExplicitPolicy 0 in the end entity:
    ; explicit_policy 0
    xor     eax, eax
    cmp     qword [rbx + PW_EXPLICIT], 0
    setne   al
    sub     [rbx + PW_EXPLICIT], rax
    cmp     dword [r13 + CS_EXT + httpasm_x509_extensions.require_explicit_policy], 0
    jne     .purpose
    mov     qword [rbx + PW_EXPLICIT], 0
.purpose:
    ; the purpose asked, of the end entity's extKeyUsage
    lea     rdi, [r13 + CS_EXT]
    call    pv_purpose
    test    eax, eax
    jnz     .fail
    ; (7a) (a)(3): the end entity's revocation, after its other checks (its issuer's key is still
    ; the working key: its own went to the spare slot)
    call    pv_revocation
    test    eax, eax
    jnz     .fail
    ; (g): the user-constrained policy set, and the verdict on it
    call    pv_policy_end
    test    eax, eax
    jnz     .fail_path
    xor     eax, eax                        ; valid
    jmp     .return

.malformed:
    mov     eax, HTTPASM_PATH_ERROR_MALFORMED
    jmp     .fail
.unsigned:
    mov     eax, HTTPASM_PATH_ERROR_UNSIGNED
    jmp     .fail
.issuer:
    mov     eax, HTTPASM_PATH_ERROR_ISSUER
    jmp     .fail
.algorithm:
    mov     eax, HTTPASM_PATH_ERROR_ALGORITHM
    jmp     .fail
.signature:
    mov     eax, HTTPASM_PATH_ERROR_SIGNATURE
    jmp     .fail
.not_yet_valid:
    mov     eax, HTTPASM_PATH_ERROR_NOT_YET_VALID
    jmp     .fail
.expired:
    mov     eax, HTTPASM_PATH_ERROR_EXPIRED
    jmp     .fail
.critical:
    mov     eax, HTTPASM_PATH_ERROR_CRITICAL
    jmp     .fail
.not_ca:
    mov     eax, HTTPASM_PATH_ERROR_NOT_CA
    jmp     .fail
.key_usage:
    mov     eax, HTTPASM_PATH_ERROR_KEY_USAGE
    jmp     .fail
.key:
    mov     eax, HTTPASM_PATH_ERROR_KEY
    jmp     .fail
.duplicate:
    mov     eax, HTTPASM_PATH_ERROR_DUPLICATE
    jmp     .fail
.too_deep:
    mov     eax, HTTPASM_PATH_ERROR_LENGTH
.fail_path:
    mov     r14, -1                         ; the path as a whole (its policy set, its depth)
.fail:
    ; eax: the error, r14: the certificate it concerns
    mov     [r15 + httpasm_path_result.error], eax
    mov     [r15 + httpasm_path_result.index], r14d
    mov     eax, -1
    jmp     .return
.length:
    mov     dword [r15 + httpasm_path_result.error], HTTPASM_PATH_ERROR_LENGTH
    mov     eax, -1
    jmp     .return
.no_work:
    mov     dword [r15 + httpasm_path_result.error], HTTPASM_PATH_ERROR_WORK
    mov     eax, -2
.return:
    add     rsp, PV_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; pv_revocation: rbx = W, r15 = the result, r14 = k, r13 = its slot (read, its extensions read)
;   -> eax 0 when certificate k is not revoked, or is not judged - no options->revocation,
;   HTTPASM_REVOCATION_END_ENTITY and k > 0, or the anchor's own certificate (CSF_ANCHOR_OWN);
;   else HTTPASM_PATH_ERROR_REVOKED (result->reason its CRLReason) or, without
;   HTTPASM_REVOCATION_SOFT, HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN (result->reason a WHY_*). RFC
;   5280 6.3 itself - and (7b) the OCSP responses judged before it - is asn1/revocation.asm's
;   (ha_revocation_check), given: the working key (its issuer's: PW_KEY until 6.1.4 replaces it,
;   so the caller asks before then), its issuer's certificate (slot k + 1's, or the anchor's -
;   none for an anchor as given: RFC 10007's keyUsage is not judged on a name and a key) and that
;   certificate's subjectPublicKeyInfo and subject (a CertID's key hash, and the name hash OpenSSL
;   and Go make: the anchor's as given too), the
;   slots above it and the anchor (an indirect CRL's issuer), the third key slot (an indirect
;   CRL issuer's key, a delegated OCSP responder's), the canonical names' scratch, the options'
;   OCSP responses. Frame: the context.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PR_FRAME        equ (ha_rv_size + 15) & ~15 ; (one push and a multiple of 16: rsp 16-aligned)

align 16
pv_revocation:
    push    rbp
    sub     rsp, PR_FRAME
    mov     rbp, rsp
    xor     eax, eax
    mov     rdx, [rbx + PW_OPTIONS]
    mov     rdx, [rdx + httpasm_path_options.revocation]
    test    rdx, rdx
    jz      .out                            ; not asked: (a)(3) the caller's
    mov     ecx, [rdx + httpasm_revocation.flags]
    test    ecx, HTTPASM_REVOCATION_END_ENTITY
    jz      .judged
    test    r14, r14
    jnz     .out                            ; a CA, and the end entity alone asked about
.judged:
    test    dword [r13 + CS_FLAGS], CSF_ANCHOR_OWN
    jnz     .out                            ; the anchor's own: trusted as given
    mov     rax, [rdx + httpasm_revocation.crls]
    mov     [rbp + ha_rv.store], rax
    mov     rax, [rdx + httpasm_revocation.more_crls]
    mov     [rbp + ha_rv.more_store], rax   ; (7d) the second store, searched with the first
    mov     [rbp + ha_rv.flags], ecx
    ; (7b) the OCSP responses (ha_revocation_args checked the block's arrays and bound)
    mov     rax, [rdx + httpasm_revocation.ocsp]
    mov     [rbp + ha_rv.ocsp], rax
    mov     rax, [rdx + httpasm_revocation.ocsp_lengths]
    mov     [rbp + ha_rv.ocsp_lengths], rax
    mov     rax, [rdx + httpasm_revocation.ocsp_count]
    mov     [rbp + ha_rv.ocsp_count], rax
    mov     eax, [rbx + PW_FLAGS]
    mov     [rbp + ha_rv.path_flags], eax
    mov     rax, [rbx + PW_TIME]
    mov     [rbp + ha_rv.time], rax
    lea     rax, [r13 + CS_CERT]
    mov     [rbp + ha_rv.cert], rax
    lea     rax, [r13 + CS_EXT]
    mov     [rbp + ha_rv.ext], rax
    mov     rax, [rbx + PW_KEY]
    mov     [rbp + ha_rv.key], rax
    ; its issuer's certificate: slot k + 1's, or the anchor's (none when taken as given) - and,
    ; for a CertID's issuerKeyHash (7b), that certificate's subjectPublicKeyInfo, an anchor's as
    ; given too (the key PW_KEY holds is the one it carries)
    lea     rax, [r14 + 1]
    cmp     rax, [rbx + PW_COUNT]
    je      .anchor_issuer
    shl     rax, CS_SHIFT
    add     rax, [rbx + PW_SLOTS]
    lea     rcx, [rax + CS_EXT]
    add     rax, CS_CERT
    mov     rdx, [rax + httpasm_certificate.spki]
    mov     rsi, [rax + httpasm_certificate.spki_length]
    mov     r8, [rax + httpasm_certificate.subject]
    mov     r9, [rax + httpasm_certificate.subject_length]
    jmp     .issuer
.anchor_issuer:
    mov     rax, [rbx + PW_ANCHOR]
    mov     rdx, [rax + httpasm_trust_anchor.certificate + httpasm_certificate.spki]
    mov     rsi, [rax + httpasm_trust_anchor.certificate + httpasm_certificate.spki_length]
    mov     r8, [rax + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    mov     r9, [rax + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    xor     eax, eax
    xor     ecx, ecx
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_ANCHOR_AS_GIVEN
    jnz     .issuer
    mov     rax, [rbx + PW_ANCHOR]
    lea     rcx, [rax + httpasm_trust_anchor.extensions]
    add     rax, httpasm_trust_anchor.certificate
.issuer:
    mov     [rbp + ha_rv.issuer_cert], rax
    mov     [rbp + ha_rv.issuer_ext], rcx
    mov     [rbp + ha_rv.issuer_spki], rdx
    mov     [rbp + ha_rv.issuer_spki_len], rsi
    mov     [rbp + ha_rv.issuer_subject], r8
    mov     [rbp + ha_rv.issuer_subject_len], r9
    mov     rax, [rbx + PW_SLOTS]
    mov     [rbp + ha_rv.slots], rax
    mov     [rbp + ha_rv.index], r14
    mov     rax, [rbx + PW_COUNT]
    mov     [rbp + ha_rv.count], rax
    mov     rax, [rbx + PW_ANCHOR]
    mov     [rbp + ha_rv.anchor], rax
    mov     rax, [rbx + PW_REV_KEY]
    mov     [rbp + ha_rv.spare_key], rax
    mov     rax, [rbx + PW_CANON_A]
    mov     [rbp + ha_rv.canon_a], rax
    mov     rax, [rbx + PW_CANON_B]
    mov     [rbp + ha_rv.canon_b], rax
    mov     rdi, rbp
    call    ha_revocation_check
    ; (7c) the end entity's: the response whose word its status took (-1: none; -2: exempt, not
    ; judged - .ocsp_word all ones) - what an engine holds a peer's stapled response to (RFC 6066
    ; 8: satisfactory or the handshake ends)
    test    r14, r14
    jnz     .answer
    mov     eax, [rbp + ha_rv.ocsp_word]
    dec     eax
    mov     [r15 + httpasm_path_result.ocsp], eax
.answer:
    ; the answer: UNREVOKED passes; REVOKED fails; UNDETERMINED fails unless soft
    xor     eax, eax
    mov     ecx, [rbp + ha_rv.status]
    cmp     ecx, HA_RV_UNREVOKED
    je      .out
    mov     edx, [rbp + ha_rv.reason]
    cmp     ecx, HA_RV_REVOKED
    jne     .undetermined
    mov     [r15 + httpasm_path_result.reason], edx
    mov     eax, HTTPASM_PATH_ERROR_REVOKED
    jmp     .out
.undetermined:
    mov     rcx, [rbx + PW_OPTIONS]
    mov     rcx, [rcx + httpasm_path_options.revocation]
    test    dword [rcx + httpasm_revocation.flags], HTTPASM_REVOCATION_SOFT
    jnz     .out                            ; soft: nothing said is no objection (eax 0)
    mov     [r15 + httpasm_path_result.reason], edx
    mov     eax, HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN
.out:
    add     rsp, PR_FRAME
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_user_policies: options->policies checked to be OBJECT IDENTIFIERs, each one element read
;   under DER; PW_USER_ANY set when the set is any-policy (no octets, or anyPolicy among them).
;   rbx = W -> eax 0, or -1 when it holds anything else. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UP_ELEMENT      equ 0                       ; httpasm_asn1 (32)
UP_SIZE         equ 32                      ; 3 pushes + 32: aligned

align 16
pv_user_policies:
    push    rbp
    push    r12
    push    r13
    sub     rsp, UP_SIZE
    mov     qword [rbx + PW_USER_ANY], 1
    mov     rax, [rbx + PW_OPTIONS]
    mov     r12, [rax + httpasm_path_options.policies]
    mov     r13, [rax + httpasm_path_options.policies_length]
    test    r13, r13
    jz      .ok                             ; no octets: any-policy
    test    r12, r12
    jz      .bad                            ; octets promised at NULL
    mov     qword [rbx + PW_USER_ANY], 0
.next:
    test    r13, r13
    jz      .ok
    lea     rdi, [rsp + UP_ELEMENT]
    mov     rsi, r12
    mov     rdx, r13
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .bad
    cmp     dword [rsp + UP_ELEMENT + httpasm_asn1.tag], HTTPASM_ASN1_OID
    jne     .bad
    mov     rax, [rsp + UP_ELEMENT + httpasm_asn1.length]
    add     r12, rax
    sub     r13, rax
    ; anyPolicy in the user's set: every policy is acceptable to the user
    mov     rdi, [rsp + UP_ELEMENT + httpasm_asn1.content]
    mov     esi, [rsp + UP_ELEMENT + httpasm_asn1.content_length]
    lea     rdx, [rel pv_any_policy]
    mov     ecx, 4
    call    pv_oid_eq
    or      [rbx + PW_USER_ANY], rax
    jmp     .next
.ok:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    add     rsp, UP_SIZE
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_purpose: rdi = a certificate's extensions -> eax 0 when its extKeyUsage allows the
;   purpose asked (none asked, no extKeyUsage, the purpose's KeyPurposeId or
;   anyExtendedKeyUsage among its purposes), else HTTPASM_PATH_ERROR_PURPOSE. rbx = W.
;   Clobbers rcx and the flags.
; -----------------------------------------------------------------------------
align 16
pv_purpose:
    xor     eax, eax
    mov     ecx, [rbx + PW_PURPOSE]
    test    ecx, ecx
    jz      .out                            ; no purpose asked
    test    dword [rdi + httpasm_x509_extensions.present], HTTPASM_EXT_EXT_KEY_USAGE
    jz      .out                            ; no extKeyUsage: no restriction
    or      ecx, HTTPASM_EKU_ANY
    test    [rdi + httpasm_x509_extensions.ext_key_usage], ecx
    jnz     .out
    mov     eax, HTTPASM_PATH_ERROR_PURPOSE
.out:
    ret

; -----------------------------------------------------------------------------
; pv_key_size: rdi = a public key (httpasm_public_key) -> eax 0, or HTTPASM_PATH_ERROR_KEY for an
;   RSA key (either kind) under PV_RSA_MIN bits (6g: NIST SP 800-131A has disallowed 1024-bit RSA
;   for signatures since 2014, and no anchor of the public bundle holds one). Clobbers the flags.
; -----------------------------------------------------------------------------
align 16
pv_key_size:
    xor     eax, eax
    cmp     dword [rdi + httpasm_public_key.kind], HTTPASM_KEY_RSA
    je      .rsa
    cmp     dword [rdi + httpasm_public_key.kind], HTTPASM_KEY_RSA_PSS
    jne     .out
.rsa:
    cmp     dword [rdi + httpasm_public_key.bits], PV_RSA_MIN
    jae     .out
    mov     eax, HTTPASM_PATH_ERROR_KEY
.out:
    ret

; -----------------------------------------------------------------------------
; pv_strict: rdi = a certificate (httpasm_certificate), rsi = its extensions, edx = PSF_* (it
;   issues; it is self-issued; it is the anchor's) -> eax 0, or HTTPASM_PATH_ERROR_PROFILE when it breaks a rule of
;   RFC 5280's profile (6g, HTTPASM_PATH_STRICT; httpasm.h lists them): its serialNumber
;   (4.1.2.2), its subject (4.1.2.6, 4.2.1.6), its key identifiers (4.2.1.1, 4.2.1.2),
;   keyUsage and basicConstraints (4.2.1.3, 4.2.1.9), nameConstraints (4.2.1.10: its dNSName
;   bases walked, pv_dns_bases), the criticality the profile fixes for policyConstraints and
;   inhibitAnyPolicy (4.2.1.11, 4.2.1.14) and for the extensions that are never critical. Each
;   is a MUST of a conforming CA that a validator can see on the certificate alone.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pv_strict:
    mov     r8, rdi                         ; the certificate
    mov     r9, rsi                         ; its extensions
    mov     r10d, edx                       ; PSF_*
    mov     r11d, [r9 + httpasm_x509_extensions.present]
    mov     ecx, [r9 + httpasm_x509_extensions.critical]   ; (a bit set here is set in present too)
    ; 4.1.2.2: serialNumber positive, not zero, 20 octets at most (its contents', a leading 00
    ; that keeps it positive among them) - an anchor's aside (PSF_ANCHOR)
    test    r10d, PSF_ANCHOR
    jnz     .issuer
    mov     rax, [r8 + httpasm_certificate.serial_length]
    dec     rax
    cmp     rax, PV_SERIAL_MAX - 1
    ja      .bad                            ; none, or past 20 octets
    mov     rax, [r8 + httpasm_certificate.serial]
    movzx   edx, byte [rax]
    test    dl, 0x80
    jnz     .bad                            ; negative
    cmp     qword [r8 + httpasm_certificate.serial_length], 1
    jne     .issuer
    test    dl, dl
    jz      .bad                            ; zero
.issuer:
    ; (4.1.2.4's empty issuer is httpasm_certificate_read's own refusal: never here.) 4.1.2.6,
    ; 4.2.1.6: an empty subject (30 00, an empty RDNSequence, is two octets) - never a CA's, and
    ; only beside a critical subjectAltName
    cmp     qword [r8 + httpasm_certificate.subject_length], 2
    ja      .identifiers
    cmp     dword [r9 + httpasm_x509_extensions.ca], 1
    je      .bad
    test    ecx, HTTPASM_EXT_SUBJECT_ALT_NAME
    jz      .bad
.identifiers:
    ; never critical: authorityKeyIdentifier (4.2.1.1), subjectKeyIdentifier (4.2.1.2),
    ; subjectDirectoryAttributes (4.2.1.8), freshestCRL (4.2.1.15), authorityInfoAccess and
    ; subjectInfoAccess (4.2.2.1, 4.2.2.2)
    test    ecx, HTTPASM_EXT_AUTHORITY_KEY_ID | HTTPASM_EXT_SUBJECT_KEY_ID | HTTPASM_EXT_SUBJECT_DIRECTORY_ATTRIBUTES | HTTPASM_EXT_FRESHEST_CRL | HTTPASM_EXT_AUTHORITY_INFO_ACCESS | HTTPASM_EXT_SUBJECT_INFO_ACCESS
    jnz     .bad
    ; 4.2.1.1: authorityKeyIdentifier's keyIdentifier in every certificate of the path but a
    ; self-issued one (an anchor's aside: PSF_ANCHOR)
    test    r10d, PSF_SELF_ISSUED | PSF_ANCHOR
    jnz     .ski
    cmp     qword [r9 + httpasm_x509_extensions.authority_key_id_length], 0
    je      .bad                            ; (no extension, or one without its keyIdentifier)
.ski:
    ; 4.2.1.2: subjectKeyIdentifier in every CA (cA TRUE)
    cmp     dword [r9 + httpasm_x509_extensions.ca], 1
    jne     .key_usage
    test    r11d, HTTPASM_EXT_SUBJECT_KEY_ID
    jz      .bad
.key_usage:
    ; 4.2.1.3: keyUsage in a certificate that issues; 4.2.1.9: keyCertSign only with cA
    test    r10d, PSF_ISSUES
    jz      .key_cert_sign
    test    r11d, HTTPASM_EXT_KEY_USAGE
    jz      .bad
.key_cert_sign:
    test    r11d, HTTPASM_EXT_KEY_USAGE
    jz      .basic
    test    dword [r9 + httpasm_x509_extensions.key_usage], PV_KEY_CERT_SIGN
    jz      .basic
    cmp     dword [r9 + httpasm_x509_extensions.ca], 1
    jne     .bad
.basic:
    ; 4.2.1.9: basicConstraints, critical, in a certificate that issues; a pathLenConstraint
    ; only with cA, and beside keyCertSign when keyUsage is there
    test    r10d, PSF_ISSUES
    jz      .path_length
    test    ecx, HTTPASM_EXT_BASIC_CONSTRAINTS
    jz      .bad
.path_length:
    cmp     dword [r9 + httpasm_x509_extensions.path_length], 0
    jl      .policy                         ; (-1: none)
    cmp     dword [r9 + httpasm_x509_extensions.ca], 1
    jne     .bad
    test    r11d, HTTPASM_EXT_KEY_USAGE
    jz      .policy
    test    dword [r9 + httpasm_x509_extensions.key_usage], PV_KEY_CERT_SIGN
    jz      .bad
.policy:
    ; 4.2.1.11, 4.2.1.14: policyConstraints and inhibitAnyPolicy critical when present
    mov     eax, r11d
    and     eax, HTTPASM_EXT_POLICY_CONSTRAINTS | HTTPASM_EXT_INHIBIT_ANY_POLICY
    mov     edx, ecx
    and     edx, eax
    cmp     edx, eax
    jne     .bad
    ; 4.2.1.10: nameConstraints only in a CA, critical, its dNSName bases domain names
    test    r11d, HTTPASM_EXT_NAME_CONSTRAINTS
    jz      .ok
    test    ecx, HTTPASM_EXT_NAME_CONSTRAINTS
    jz      .bad
    cmp     dword [r9 + httpasm_x509_extensions.ca], 1
    jne     .bad
    push    r9                              ; (one push: aligned at the call)
    mov     rdi, [r9 + httpasm_x509_extensions.permitted_subtrees]
    mov     rsi, [r9 + httpasm_x509_extensions.permitted_subtrees_length]
    call    pv_dns_bases
    mov     r9, [rsp]
    test    eax, eax
    jnz     .bad_pop
    mov     rdi, [r9 + httpasm_x509_extensions.excluded_subtrees]
    mov     rsi, [r9 + httpasm_x509_extensions.excluded_subtrees_length]
    call    pv_dns_bases
    pop     r9
    test    eax, eax
    jnz     .bad
.ok:
    xor     eax, eax
    ret
.bad_pop:
    pop     r9
.bad:
    mov     eax, HTTPASM_PATH_ERROR_PROFILE
    ret

; -----------------------------------------------------------------------------
; pv_dns_bases: rdi = GeneralSubtrees' contents, rsi = their length -> eax 0, or -1 when a
;   dNSName base is no domain name: a leading or a trailing "." (4.2.1.10: a DNS constraint is a
;   name labels are added to on the left - the leading "." belongs to URI and mailbox
;   constraints, which OpenSSL's and Go's reading of a dNSName base follow). A base of no octets
;   (every name) is no bad one. httpasm_certificate_extensions read each subtree.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
DB_NAME         equ 0                       ; httpasm_general_name (40)
DB_SIZE         equ 48                      ; 3 pushes + 48: aligned

align 16
pv_dns_bases:
    push    rbp
    push    r12
    push    r13
    sub     rsp, DB_SIZE
    mov     r12, rdi
    mov     r13, rsi
    xor     ebp, ebp
.next:
    test    r13, r13
    jz      .out
    lea     rdi, [rsp + DB_NAME]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_general_subtree_read
    test    rax, rax
    jle     .out                            ; (httpasm_certificate_extensions read each one)
    add     r12, rax
    sub     r13, rax
    cmp     dword [rsp + DB_NAME + httpasm_general_name.kind], HTTPASM_GN_DNS
    jne     .next
    mov     rcx, [rsp + DB_NAME + httpasm_general_name.value_length]
    test    rcx, rcx
    jz      .next
    mov     rdx, [rsp + DB_NAME + httpasm_general_name.value]
    cmp     byte [rdx], '.'
    je      .bad
    cmp     byte [rdx + rcx - 1], '.'
    jne     .next
.bad:
    mov     ebp, -1
.out:
    mov     eax, ebp
    add     rsp, DB_SIZE
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_name_form: edi = a name's form, rsi/rdx = its value -> eax 0 with rsi/rdx the name as the
;   constraints compare it, or -1 when it is no name of its form (6g: HTTPASM_PATH_ERROR_NAME
;   then - no subtree can say where it lies, and read another way it could stand inside an
;   excluded one). A dNSName: an absolute name's one trailing "." left out, as 6e's identity
;   matching leaves it out - so the name a constraint judged is the name an identity check
;   reads ("bar.example.com." stood outside an excluded "bar.example.com" yet matched it as an
;   identity) - then RFC 1034/1123's preferred syntax with 6e's wildcard (ha_identity_name); an
;   rfc822Name: RFC 5321 4.1.2's Mailbox (pv_mailbox). Other forms pass as they are.
;   rdi kept; clobbers rax, rcx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_name_form:
    cmp     edi, HTTPASM_GN_RFC822
    je      pv_mailbox
    xor     eax, eax
    cmp     edi, HTTPASM_GN_DNS
    jne     .out
    cmp     rdx, 1
    jbe     .syntax
    cmp     byte [rsi + rdx - 1], '.'
    jne     .syntax
    dec     rdx                             ; (an absolute name: its trailing "." left out)
.syntax:
    mov     eax, -1
    test    rdx, rdx
    jz      .out                            ; (no octets: no name - ha_identity_name is never
                                            ; given one)
    push    rdi
    push    rsi
    push    rdx                             ; (3 pushes: aligned at the call)
    mov     rdi, rsi
    mov     rsi, rdx
    mov     edx, 1                          ; a presented name: the wildcard label allowed
    call    ha_identity_name                ; -> -1, or 0 / 1 (a name, a wildcard name)
    pop     rdx
    pop     rsi
    pop     rdi
    sar     eax, 31                         ; -1 stays, 0 and 1 become 0
.out:
    ret

; -----------------------------------------------------------------------------
; pv_mailbox: rsi/rdx = an rfc822Name -> eax 0 when it is RFC 5321 4.1.2's Mailbox, else -1
;   (6g). Local-part "@" Domain: the local part a Dot-string - atoms of atext (pv_atext) joined
;   by single dots - or a Quoted-string (printable ASCII; '"' and '\' only as a backslash
;   pair's second octet), 64 octets at most (4.5.3.1.1); the domain an address-literal
;   ("[" ... "]") or a domain name in preferred syntax without a wildcard (ha_identity_name).
;   pv_mail_match's host after the last "@" is then the domain this read found.
;   rdi, rsi and rdx kept; clobbers rax, rcx, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_mailbox:
    mov     eax, -1
    test    rdx, rdx
    jz      .out
    xor     ecx, ecx                        ; the next octet
    cmp     byte [rsi], '"'
    je      .quoted
    ; a Dot-string: atext runs with single dots between them, up to the "@"
    xor     r8d, r8d                        ; the atom's start
    lea     r10, [rel pv_atext]
.dot:
    cmp     rcx, rdx
    jae     .out                            ; no "@"
    movzx   r9d, byte [rsi + rcx]
    cmp     r9b, '@'
    je      .dot_end
    cmp     r9b, '.'
    je      .dot_dot
    cmp     r9d, 127
    ja      .out                            ; not ASCII
    bt      dword [r10], r9d
    jnc     .out                            ; not atext
    inc     rcx
    jmp     .dot
.dot_dot:
    cmp     rcx, r8
    je      .out                            ; an empty atom: a leading dot, or two together
    inc     rcx
    mov     r8, rcx
    jmp     .dot
.dot_end:
    cmp     rcx, r8
    je      .out                            ; an empty atom before the "@": a trailing dot, or none
    jmp     .local_end
.quoted:
    inc     rcx                             ; past the opening '"'
.q:
    cmp     rcx, rdx
    jae     .out                            ; unterminated
    movzx   r9d, byte [rsi + rcx]
    cmp     r9b, '"'
    je      .q_end
    cmp     r9b, '\'
    jne     .q_text
    inc     rcx                             ; a backslash pair: the octet it quotes
    cmp     rcx, rdx
    jae     .out
    movzx   r9d, byte [rsi + rcx]
.q_text:
    sub     r9d, ' '
    cmp     r9d, '~' - ' '
    ja      .out                            ; a control octet, DEL, or not ASCII
    inc     rcx
    jmp     .q
.q_end:
    inc     rcx                             ; past the closing '"'
    cmp     rcx, rdx
    jae     .out
    cmp     byte [rsi + rcx], '@'
    jne     .out                            ; the "@" right after it
.local_end:
    ; rcx: the "@" (the local part's octets); then the domain, an octet at least
    cmp     rcx, PV_LOCAL_MAX
    ja      .out
    lea     r8, [rcx + 1]
    mov     r9, rdx
    sub     r9, r8                          ; the domain's octets
    jz      .out
    cmp     byte [rsi + r8], '['
    je      .literal
    push    rdi
    push    rsi
    push    rdx                             ; (3 pushes: aligned at the call)
    lea     rdi, [rsi + r8]
    mov     rsi, r9
    xor     edx, edx                        ; no wildcard in a mailbox's domain
    call    ha_identity_name                ; -> 0 a name, -1 not
    pop     rdx
    pop     rsi
    pop     rdi
    jmp     .out
.literal:
    ; an address-literal: "[" ... "]", 3 octets at least - nothing inside it is compared (no
    ; rfc822Name base names a literal host)
    cmp     r9, 3
    jb      .out
    cmp     byte [rsi + rdx - 1], ']'
    jne     .out
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; pv_ca: the certificate in slot r13 issues the next one - RFC 5280 6.1.4 (k) a v3 certificate
;   whose basicConstraints says cA (a v1 or v2 certificate: no out-of-band means here), (l) not
;   self-issued: max_path_length above 0, then one less, (m) its pathLenConstraint when less,
;   (n) keyCertSign when it has keyUsage; and the purpose asked, of its extKeyUsage (the
;   chaining every validator practices). rbx = W -> eax 0 or the error.
;   Clobbers rax, rcx and the flags.
; -----------------------------------------------------------------------------
align 16
pv_ca:
    mov     eax, HTTPASM_PATH_ERROR_NOT_CA
    cmp     dword [r13 + CS_CERT + httpasm_certificate.version], 3
    jne     .out
    test    dword [r13 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_BASIC_CONSTRAINTS
    jz      .out
    cmp     dword [r13 + CS_EXT + httpasm_x509_extensions.ca], 1
    jne     .out
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jnz     .length_constraint              ; (l) counts only certificates that are not self-issued
    mov     eax, HTTPASM_PATH_ERROR_PATH_LENGTH
    cmp     qword [rbx + PW_MAX_LENGTH], 0
    je      .out
    dec     qword [rbx + PW_MAX_LENGTH]
.length_constraint:
    movsxd  rax, dword [r13 + CS_EXT + httpasm_x509_extensions.path_length]
    test    rax, rax
    js      .usage                          ; (-1: none)
    cmp     rax, [rbx + PW_MAX_LENGTH]
    jae     .usage
    mov     [rbx + PW_MAX_LENGTH], rax
.usage:
    test    dword [r13 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .purpose
    mov     eax, HTTPASM_PATH_ERROR_KEY_USAGE
    test    dword [r13 + CS_EXT + httpasm_x509_extensions.key_usage], PV_KEY_CERT_SIGN
    jz      .out
.purpose:
    lea     rdi, [r13 + CS_EXT]
    jmp     pv_purpose                      ; (its answer is this one's)
.out:
    ret

; -----------------------------------------------------------------------------
; pv_names_all: the names of the certificate in slot r13 (index r14) held to every CA's name
;   constraints above it - the anchor's (unless HTTPASM_PATH_ANCHOR_AS_GIVEN), then each
;   certificate's from the anchor down to the one that issued it. rbx = W -> eax 0 or the
;   error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pv_names_all:
    push    r12
    push    rbp
    sub     rsp, 8                          ; (2 pushes + 8: aligned)
    test    dword [rbx + PW_FLAGS], HTTPASM_PATH_ANCHOR_AS_GIVEN
    jnz     .cas
    mov     rsi, [rbx + PW_ANCHOR]
    lea     rsi, [rsi + httpasm_trust_anchor.extensions]
    test    dword [rsi + httpasm_x509_extensions.present], HTTPASM_EXT_NAME_CONSTRAINTS
    jz      .cas
    mov     rdi, r13
    call    pv_names
    test    eax, eax
    jnz     .out
.cas:
    mov     r12, [rbx + PW_COUNT]           ; k' from n - 1 down to k + 1
.ca:
    dec     r12
    cmp     r12, r14
    jbe     .ok
    mov     rsi, r12
    shl     rsi, CS_SHIFT
    add     rsi, [rbx + PW_SLOTS]
    add     rsi, CS_EXT
    test    dword [rsi + httpasm_x509_extensions.present], HTTPASM_EXT_NAME_CONSTRAINTS
    jz      .ca
    mov     rdi, r13
    call    pv_names
    test    eax, eax
    jnz     .out
    jmp     .ca
.ok:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     rbp
    pop     r12
    ret

; -----------------------------------------------------------------------------
; pv_names: rdi = a certificate's slot, rsi = a CA's extensions (which carry nameConstraints)
;   -> eax 0, or HTTPASM_PATH_ERROR_NAME / _NAME_FORM / _WORK. The certificate's names: its
;   subject as a directoryName when it is not empty (4.2.1.10), its subject's emailAddress
;   attributes as rfc822Names when it has no subjectAltName, and each of its subjectAltName's
;   names. A form the CA constrains (in either subtree list) that cannot be compared
;   (x400Address, ediPartyName, registeredID, an otherName under otherName constraints) refuses
;   the path: 4.2.1.10 has a validator that cannot process a constraint reject such a name. (M3
;   step 10a) RFC 9598's SmtpUTF8Mailbox is held to the rfc822Name constraints by its domain (9598
;   6: pv_smtp_match) - before 10a it refused the path as a form not compared. A URI without a
;   domain host under URI constraints refuses it as well (HTTPASM_PATH_ERROR_NAME: 4.2.1.10's
;   MUST), and so does an SmtpUTF8Mailbox whose domain is no A-label or NR-LDH name. rbx = W.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
NC_NAME         equ 0                       ; httpasm_general_name (40)
NC_ELEMENT      equ 40                      ; httpasm_asn1 (32)
NC_PERMITTED    equ 72                      ; (dword) the forms its permitted subtrees name
NC_EXCLUDED     equ 76                      ; (dword) its excluded subtrees'
NC_FORMS        equ 80                      ; (dword) either's
NC_SET          equ 88                      ; an RDN's attributes: the next one
NC_SET_LEFT     equ 96
NC_ATV          equ 104                     ; an attribute's contents (type, then value)
NC_ATV_LEFT     equ 112
NC_SUBTREES     equ 120                     ; (6g) the CA's subtrees, permitted and excluded
NC_SIZE         equ 128                     ; 5 pushes + 128: aligned

align 16
pv_names:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, NC_SIZE
    mov     r12, rdi                        ; the certificate's slot
    mov     r13, rsi                        ; the CA's extensions
    mov     rdi, [r13 + httpasm_x509_extensions.permitted_subtrees]
    mov     rsi, [r13 + httpasm_x509_extensions.permitted_subtrees_length]
    call    pv_forms
    mov     [rsp + NC_PERMITTED], eax
    mov     [rsp + NC_SUBTREES], rdx
    mov     rdi, [r13 + httpasm_x509_extensions.excluded_subtrees]
    mov     rsi, [r13 + httpasm_x509_extensions.excluded_subtrees_length]
    call    pv_forms
    mov     [rsp + NC_EXCLUDED], eax
    add     [rsp + NC_SUBTREES], rdx
    or      eax, [rsp + NC_PERMITTED]
    mov     [rsp + NC_FORMS], eax

    ; (6g) the walk's bound, charged before any of it: this certificate's names times the CA's
    ; subtrees (each name may walk every subtree of the lists its form is in, compared or not),
    ; added to the path's charges; past PV_COMPARES_MAX the path is WORK at once - OpenSSL's
    ; NAME_CONSTRAINTS_check rule and bound, so a pathological pair is refused after a count of
    ; its names, not after a million comparisons. (Both counts are below 2^24 - a certificate's
    ; octets - so the product, and the sum, fit in 64 bits.)
    mov     rdi, r12
    call    pv_name_count
    mul     qword [rsp + NC_SUBTREES]       ; rdx:rax = names x subtrees (rdx 0)
    add     rax, [rbx + PW_PAIRS]
    cmp     rax, PV_COMPARES_MAX
    ja      .work
    mov     [rbx + PW_PAIRS], rax

    ; the subject, when not empty (30 00: the two octets of an empty RDNSequence), as a
    ; directoryName - compared in canonical form
    test    dword [rsp + NC_FORMS], 1 << HTTPASM_GN_DIRECTORY
    jz      .emails
    cmp     qword [r12 + CS_CERT + httpasm_certificate.subject_length], 2
    jbe     .emails
    mov     rdi, [rbx + PW_CANON_A]
    mov     esi, PV_CANON_MAX
    mov     rdx, [r12 + CS_CERT + httpasm_certificate.subject]
    mov     rcx, [r12 + CS_CERT + httpasm_certificate.subject_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .work                           ; past 8 KiB or 64 RDNs: no comparison possible
    mov     edi, HTTPASM_GN_DIRECTORY
    mov     rsi, [rbx + PW_CANON_A]
    mov     rdx, rax
    call    .check
    test    eax, eax
    jnz     .out

.emails:
    ; without a subjectAltName, the subject's emailAddress attributes (IA5Strings) are its
    ; rfc822Names (4.2.1.10)
    test    dword [r12 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_SUBJECT_ALT_NAME
    jnz     .alt_names
    test    dword [rsp + NC_FORMS], 1 << HTTPASM_GN_RFC822
    jz      .done
    lea     rdi, [rsp + NC_ELEMENT]
    mov     rsi, [r12 + CS_CERT + httpasm_certificate.subject]
    mov     rdx, [r12 + CS_CERT + httpasm_certificate.subject_length]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .work                           ; (httpasm_certificate_read checked the Name)
    mov     r14, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     r15, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
.rdn:
    test    r15, r15
    jz      .done
    lea     rdi, [rsp + NC_ELEMENT]
    mov     rsi, r14
    mov     rdx, r15
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .work
    mov     rax, [rsp + NC_ELEMENT + httpasm_asn1.length]
    add     r14, rax
    sub     r15, rax
    mov     rax, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     [rsp + NC_SET], rax
    mov     rax, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
    mov     [rsp + NC_SET_LEFT], rax
.attribute:
    cmp     qword [rsp + NC_SET_LEFT], 0
    je      .rdn
    lea     rdi, [rsp + NC_ELEMENT]
    mov     rsi, [rsp + NC_SET]
    mov     rdx, [rsp + NC_SET_LEFT]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read               ; AttributeTypeAndValue
    test    eax, eax
    jnz     .work
    mov     rax, [rsp + NC_ELEMENT + httpasm_asn1.length]
    add     [rsp + NC_SET], rax
    sub     [rsp + NC_SET_LEFT], rax
    mov     rsi, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     rdx, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
    mov     [rsp + NC_ATV], rsi
    mov     [rsp + NC_ATV_LEFT], rdx
    lea     rdi, [rsp + NC_ELEMENT]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read               ; its type
    test    eax, eax
    jnz     .work
    mov     rdi, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     esi, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
    lea     rdx, [rel pv_email_address]
    mov     ecx, 9
    call    pv_oid_eq
    test    eax, eax
    jz      .attribute
    mov     rsi, [rsp + NC_ATV]             ; its value, after the type
    mov     rdx, [rsp + NC_ATV_LEFT]
    mov     rax, [rsp + NC_ELEMENT + httpasm_asn1.length]
    add     rsi, rax
    sub     rdx, rax
    lea     rdi, [rsp + NC_ELEMENT]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .attribute                      ; (a value the reader takes apart from its type)
    cmp     dword [rsp + NC_ELEMENT + httpasm_asn1.tag], HTTPASM_ASN1_IA5_STRING
    jne     .attribute                      ; (PKCS #9 defines it an IA5String)
    mov     edi, HTTPASM_GN_RFC822
    mov     rsi, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     rdx, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
    call    pv_name_form                    ; (6g) a mailbox, or no name of its form
    test    eax, eax
    jnz     .name
    call    .check
    test    eax, eax
    jnz     .out
    jmp     .attribute

.alt_names:
    mov     r14, [r12 + CS_EXT + httpasm_x509_extensions.subject_alt_names]
    mov     r15, [r12 + CS_EXT + httpasm_x509_extensions.subject_alt_names_length]
.alt:
    test    r15, r15
    jz      .done
    lea     rdi, [rsp + NC_NAME]
    mov     rsi, r14
    mov     rdx, r15
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    jle     .work                           ; (httpasm_certificate_extensions read each one)
    add     r14, rax
    sub     r15, rax
    mov     eax, [rsp + NC_NAME + httpasm_general_name.kind]
    mov     ecx, [rsp + NC_FORMS]
    cmp     eax, HTTPASM_GN_OTHER
    je      .other
    bt      ecx, eax
    jnc     .alt                            ; a form the CA does not constrain
    cmp     eax, HTTPASM_GN_DIRECTORY
    je      .directory
    cmp     eax, HTTPASM_GN_RFC822
    je      .compare
    cmp     eax, HTTPASM_GN_DNS
    je      .compare
    cmp     eax, HTTPASM_GN_URI
    je      .compare
    cmp     eax, HTTPASM_GN_IP
    je      .compare
    jmp     .form                           ; x400Address, ediPartyName, registeredID
.other:
    ; an otherName: under otherName constraints, never comparable here; RFC 9598's
    ; SmtpUTF8Mailbox is a mailbox rfc822Name constraints govern too (9598 6)
    test    ecx, 1 << HTTPASM_GN_OTHER
    jnz     .form
    test    ecx, 1 << HTTPASM_GN_RFC822
    jz      .alt
    mov     rdi, [rsp + NC_NAME + httpasm_general_name.other_type]
    mov     esi, [rsp + NC_NAME + httpasm_general_name.other_type_length]
    lea     rdx, [rel pv_smtp_utf8]
    mov     ecx, 8
    call    pv_oid_eq
    test    eax, eax
    jz      .alt                            ; another otherName: no rfc822Name base holds it
    ; (M3 step 10a) RFC 9598 6: the mailbox held to the rfc822Name bases by its domain - the
    ; UTF8String's octets after its last '@', which 9598 3 has in A-labels and NR-LDH labels
    ; (ASCII), its local part (UTF-8) no part of it. A mailbox without '@' or a local part, or
    ; whose domain is no such name (a U-label 9598 3 forbids there, an address literal), cannot
    ; be placed under them: it refuses the path, as an rfc822Name that is no mailbox does
    lea     rdi, [rsp + NC_ELEMENT]
    mov     rsi, [rsp + NC_NAME + httpasm_general_name.value]
    mov     rdx, [rsp + NC_NAME + httpasm_general_name.value_length]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read               ; the UTF8String (httpasm_general_name_read checked it)
    test    eax, eax
    jnz     .work
    mov     rsi, [rsp + NC_ELEMENT + httpasm_asn1.content]
    mov     rdx, [rsp + NC_ELEMENT + httpasm_asn1.content_length]
    mov     rcx, rdx
.smtp_at:
    test    rcx, rcx
    jz      .name                           ; no '@': no mailbox
    dec     rcx
    cmp     byte [rsi + rcx], '@'
    jne     .smtp_at
    test    rcx, rcx
    jz      .name                           ; no local part before it
    lea     rsi, [rsi + rcx + 1]            ; the domain
    sub     rdx, rcx
    dec     rdx
    jz      .name                           ; none after it
    push    rsi
    push    rdx                             ; (2 pushes: the frame stays aligned at the call)
    mov     rdi, rsi
    mov     rsi, rdx
    xor     edx, edx                        ; no wildcard in a mailbox's domain
    call    ha_identity_name                ; -> 0 a name in preferred syntax, -1 not
    pop     rdx
    pop     rsi
    test    eax, eax
    jnz     .name
    mov     edi, HTTPASM_GN_RFC822 | PV_SMTP
    call    .check
    test    eax, eax
    jnz     .out
    jmp     .alt
.directory:
    mov     rdi, [rbx + PW_CANON_A]
    mov     esi, PV_CANON_MAX
    mov     rdx, [rsp + NC_NAME + httpasm_general_name.value]
    mov     rcx, [rsp + NC_NAME + httpasm_general_name.value_length]
    call    httpasm_name_canonical
    test    rax, rax
    js      .work
    mov     edi, HTTPASM_GN_DIRECTORY
    mov     rsi, [rbx + PW_CANON_A]
    mov     rdx, rax
    call    .check
    test    eax, eax
    jnz     .out
    jmp     .alt
.compare:
    cmp     eax, HTTPASM_GN_URI
    jne     .compare_name
    ; under URI constraints - permitted or excluded alike - a URI whose host is no domain name
    ; refuses its certificate (4.2.1.10): no base could say where it lies
    mov     rdi, [rsp + NC_NAME + httpasm_general_name.value]
    mov     rsi, [rsp + NC_NAME + httpasm_general_name.value_length]
    call    pv_uri_host
    test    rdx, rdx
    jz      .name
    mov     eax, HTTPASM_GN_URI
.compare_name:
    mov     edi, eax
    mov     rsi, [rsp + NC_NAME + httpasm_general_name.value]
    mov     rdx, [rsp + NC_NAME + httpasm_general_name.value_length]
    call    pv_name_form                    ; (6g) the name as compared, or no name of its form
    test    eax, eax
    jnz     .name
    call    .check
    test    eax, eax
    jnz     .out
    jmp     .alt

.name:
    mov     eax, HTTPASM_PATH_ERROR_NAME
    jmp     .out
.form:
    mov     eax, HTTPASM_PATH_ERROR_NAME_FORM
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
    jmp     .out
.done:
    xor     eax, eax
.out:
    add     rsp, NC_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

    ; .check: edi = a name's form, rsi/rdx = its value (a directoryName's canonical form) ->
    ; eax 0, HTTPASM_PATH_ERROR_NAME or _WORK: inside one of the CA's permitted subtrees of its
    ; form when it has any, inside none of its excluded ones. The stack is 8 off alignment
    ; here (the call's return address): pv_name_check realigns it.
.check:
    mov     rcx, r13
    mov     r8d, [rsp + 8 + NC_PERMITTED]
    mov     r9d, [rsp + 8 + NC_EXCLUDED]
    jmp     pv_name_check

; -----------------------------------------------------------------------------
; pv_forms: rdi = GeneralSubtrees' contents, rsi = their length -> eax = the forms they name
;   (bit HTTPASM_GN_* each), rdx = how many subtrees there are (6g: the walk's bound, pv_names).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
FO_NAME         equ 0                       ; httpasm_general_name (40)
FO_COUNT        equ 40                      ; (6g) the subtrees read
FO_SIZE         equ 48                      ; 3 pushes + 48: aligned

align 16
pv_forms:
    push    rbp
    push    r12
    push    r13
    sub     rsp, FO_SIZE
    mov     r12, rdi
    mov     r13, rsi
    xor     ebp, ebp
    mov     qword [rsp + FO_COUNT], 0
.next:
    test    r13, r13
    jz      .out
    lea     rdi, [rsp + FO_NAME]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_general_subtree_read
    test    rax, rax
    jle     .out                            ; (httpasm_certificate_extensions read each one)
    add     r12, rax
    sub     r13, rax
    inc     qword [rsp + FO_COUNT]
    mov     ecx, [rsp + FO_NAME + httpasm_general_name.kind]
    bts     ebp, ecx
    jmp     .next
.out:
    mov     eax, ebp
    mov     rdx, [rsp + FO_COUNT]
    add     rsp, FO_SIZE
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_name_count: rdi = a certificate's slot -> rax = an upper bound on the names pv_names may
;   walk a CA's subtrees with (6g): 1 for its subject (a directoryName), each of its subject's
;   attributes (an emailAddress among them is an rfc822Name when there is no subjectAltName),
;   and each of its subjectAltName's entries - the names OpenSSL's NAME_CONSTRAINTS_check
;   counts, and one more. httpasm_certificate_read read the subject and
;   httpasm_certificate_extensions each GeneralName under DER, so every read here answers again
;   (a read that did not would end the count: a count too small only charges less, and the
;   comparisons are still counted). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
NM_ELEMENT      equ 0                       ; httpasm_asn1 (32)
NM_NAME         equ 32                      ; httpasm_general_name (40)
NM_SET          equ 72                      ; an RDN's attributes left: where, and how many octets
NM_SET_LEFT     equ 80
NM_SIZE         equ 88                      ; the return, 4 pushes and 88: 128, aligned at the calls

align 16
pv_name_count:
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, NM_SIZE
    mov     r12, rdi                        ; the slot
    mov     ebp, 1                          ; the subject itself
    ; the subject's attributes: RDNSequence's SETs, each SET's AttributeTypeAndValues
    lea     rdi, [rsp + NM_ELEMENT]
    mov     rsi, [r12 + CS_CERT + httpasm_certificate.subject]
    mov     rdx, [r12 + CS_CERT + httpasm_certificate.subject_length]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .alt_names
    mov     r13, [rsp + NM_ELEMENT + httpasm_asn1.content]
    mov     r14, [rsp + NM_ELEMENT + httpasm_asn1.content_length]
.rdn:
    test    r14, r14
    jz      .alt_names
    lea     rdi, [rsp + NM_ELEMENT]
    mov     rsi, r13
    mov     rdx, r14
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .alt_names
    mov     rax, [rsp + NM_ELEMENT + httpasm_asn1.length]
    add     r13, rax
    sub     r14, rax
    mov     rax, [rsp + NM_ELEMENT + httpasm_asn1.content]
    mov     [rsp + NM_SET], rax
    mov     rax, [rsp + NM_ELEMENT + httpasm_asn1.content_length]
    mov     [rsp + NM_SET_LEFT], rax
.attribute:
    cmp     qword [rsp + NM_SET_LEFT], 0
    je      .rdn
    lea     rdi, [rsp + NM_ELEMENT]
    mov     rsi, [rsp + NM_SET]
    mov     rdx, [rsp + NM_SET_LEFT]
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read               ; AttributeTypeAndValue
    test    eax, eax
    jnz     .alt_names
    mov     rax, [rsp + NM_ELEMENT + httpasm_asn1.length]
    add     [rsp + NM_SET], rax
    sub     [rsp + NM_SET_LEFT], rax
    inc     rbp
    jmp     .attribute
.alt_names:
    ; the subjectAltName's entries, when it has one
    test    dword [r12 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_SUBJECT_ALT_NAME
    jz      .out
    mov     r13, [r12 + CS_EXT + httpasm_x509_extensions.subject_alt_names]
    mov     r14, [r12 + CS_EXT + httpasm_x509_extensions.subject_alt_names_length]
.alt:
    test    r14, r14
    jz      .out
    lea     rdi, [rsp + NM_NAME]
    mov     rsi, r13
    mov     rdx, r14
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    jle     .out
    add     r13, rax
    sub     r14, rax
    inc     rbp
    jmp     .alt
.out:
    mov     rax, rbp
    add     rsp, NM_SIZE
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_name_check: edi = a name's form, rsi = its value, rdx = its length, rcx = the CA's
;   extensions, r8d / r9d = the forms its permitted / excluded subtrees name -> eax 0,
;   HTTPASM_PATH_ERROR_NAME (outside every permitted subtree of its form, or inside an excluded
;   one) or _WORK. (10a) edi may carry PV_SMTP above HTTPASM_GN_RFC822: an SmtpUTF8Mailbox's
;   domain against the rfc822Name subtrees - bt below takes the form's bit modulo 32, so the
;   mode leaves it the rfc822Name bit, and pv_subtrees_match and pv_match read the mode on.
;   rbx = W. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pv_name_check:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15                             ; (5 pushes: aligned at the calls)
    mov     r12d, edi                       ; the form
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx
    mov     ebp, r9d
    bt      r8d, r12d
    jnc     .excluded
    mov     rdi, [r15 + httpasm_x509_extensions.permitted_subtrees]
    mov     rsi, [r15 + httpasm_x509_extensions.permitted_subtrees_length]
    mov     edx, r12d
    mov     rcx, r13
    mov     r8, r14
    xor     r9d, r9d                        ; (permitted: a name within a base)
    call    pv_subtrees_match
    test    eax, eax
    js      .work
    jz      .name                           ; in no permitted subtree of its form
.excluded:
    bt      ebp, r12d
    jnc     .ok
    mov     rdi, [r15 + httpasm_x509_extensions.excluded_subtrees]
    mov     rsi, [r15 + httpasm_x509_extensions.excluded_subtrees_length]
    mov     edx, r12d
    mov     rcx, r13
    mov     r8, r14
    mov     r9d, 1                          ; (excluded: a wildcard that may stand for a base too)
    call    pv_subtrees_match
    test    eax, eax
    js      .work
    jnz     .name                           ; in an excluded subtree
.ok:
    xor     eax, eax
    jmp     .out
.name:
    mov     eax, HTTPASM_PATH_ERROR_NAME
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_subtrees_match: rdi = GeneralSubtrees' contents, rsi = their length, edx = a form (10a:
;   with PV_SMTP's mode, an rfc822Name base's form for an SmtpUTF8Mailbox's domain), rcx =
;   a name of that form, r8 = its length, r9d = 1 for an excluded list (0: permitted) -> eax 1
;   when a base of that form admits the name (for an excluded list: or, for a wildcard dNSName,
;   may stand for the base - pv_dns_match), 0 when none does, -1 past PV_COMPARES_MAX
;   comparisons (or a base canonicalization refuses). rbx = W. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
SM_BASE         equ 0                       ; httpasm_general_name (40)
SM_EXCLUDED     equ 40                      ; (dword) r9d: the list is an excluded one
SM_SIZE         equ 48                      ; 5 pushes + 48: aligned

align 16
pv_subtrees_match:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SM_SIZE
    mov     [rsp + SM_EXCLUDED], r9d        ; (kept across the reads, which clobber r9)
    mov     r12, rdi
    mov     r13, rsi
    mov     ebp, edx
    mov     r14, rcx
    mov     r15, r8
.next:
    test    r13, r13
    jz      .none
    lea     rdi, [rsp + SM_BASE]
    mov     rsi, r12
    mov     rdx, r13
    call    httpasm_general_subtree_read
    test    rax, rax
    jle     .bad                            ; (httpasm_certificate_extensions read each one)
    add     r12, rax
    sub     r13, rax
    mov     eax, ebp
    and     eax, 0xFF                       ; (10a) the form, PV_SMTP's mode left out
    cmp     [rsp + SM_BASE + httpasm_general_name.kind], eax
    jne     .next
    inc     qword [rbx + PW_COMPARES]
    cmp     qword [rbx + PW_COMPARES], PV_COMPARES_MAX
    ja      .bad
    mov     edi, ebp
    mov     rsi, r14
    mov     rdx, r15
    mov     rcx, [rsp + SM_BASE + httpasm_general_name.value]
    mov     r8, [rsp + SM_BASE + httpasm_general_name.value_length]
    mov     r9d, [rsp + SM_EXCLUDED]
    call    pv_match
    test    eax, eax
    js      .bad
    jz      .next
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    add     rsp, SM_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_match: edi = a form, rsi/rdx = a name of it, rcx/r8 = a base of it, r9d = 1 when the base
;   is an excluded one -> eax 1 when the base admits the name, 0 when not, -1 when a base's
;   canonical form cannot be made. Each matcher takes (rdi = name, rsi = its length, rdx =
;   base, rcx = its length; r9d passed through - only pv_dns_match reads it). (10a) The form
;   HTTPASM_GN_RFC822 with PV_SMTP is an SmtpUTF8Mailbox's domain against an rfc822Name base
;   (pv_smtp_match).
; -----------------------------------------------------------------------------
align 16
pv_match:
    mov     eax, edi
    mov     rdi, rsi
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, r8
    cmp     eax, HTTPASM_GN_RFC822 | PV_SMTP
    je      pv_smtp_match
    cmp     eax, HTTPASM_GN_DNS
    je      pv_dns_match
    cmp     eax, HTTPASM_GN_RFC822
    je      pv_mail_match
    cmp     eax, HTTPASM_GN_URI
    je      pv_uri_match
    cmp     eax, HTTPASM_GN_IP
    je      pv_ip_match
    jmp     pv_dn_match                     ; directoryName: pv_names sends no other form here

; -----------------------------------------------------------------------------
; pv_ends_with: rdi/rsi = a string, rdx/rcx = a suffix -> eax 1 when the string ends with the
;   suffix, ASCII letters' case ignored (DNS names and hosts: RFC 4343), else 0.
;   Clobbers rcx, rdx, rdi, r8-r10 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_ends_with:
    xor     eax, eax
    cmp     rcx, rsi
    ja      .out
    add     rdi, rsi
    sub     rdi, rcx                        ; the string's last rcx octets
.next:
    test    rcx, rcx
    jz      .yes
    movzx   r8d, byte [rdi]
    movzx   r9d, byte [rdx]
    lea     r10d, [r8 - 'A']
    cmp     r10d, 'Z' - 'A'
    ja      .folded_a
    or      r8d, 0x20
.folded_a:
    lea     r10d, [r9 - 'A']
    cmp     r10d, 'Z' - 'A'
    ja      .folded_b
    or      r9d, 0x20
.folded_b:
    cmp     r8d, r9d
    jne     .out
    inc     rdi
    inc     rdx
    dec     rcx
    jmp     .next
.yes:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; pv_dns_match: a dNSName and a base (4.2.1.10): a base of no octets admits every name; a base
;   with a leading "." the names below it (at least a label more); else the base itself and the
;   names below it on a label boundary. ASCII case ignored. For an excluded base (r9d = 1), a
;   wildcard name "*.Y" is also inside it when the base is one label more than Y ("bar.Y"): the
;   wildcard may stand for the excluded name, so the name is held to it as if it were that name
;   (x509-limbo's CVE-2025-61727 case; Go's fix - RFC 5280 and RFC 9525 together leave it open,
;   and the defensive reading refuses). A wildcard is never permitted by such a base: it is not
;   inside it (the plain rule), and may stand for names outside it. -> eax 1 / 0.
;   Clobbers rcx, rdx, rdi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_dns_match:
    ; (6g) a base's one trailing "." left out, as a name's is (pv_name_form): an absolute
    ; "example.com." is the domain "example.com" (HTTPASM_PATH_STRICT refuses such a base)
    cmp     rcx, 1
    jbe     .base
    cmp     byte [rdx + rcx - 1], '.'
    jne     .base
    dec     rcx
.base:
    mov     eax, 1
    test    rcx, rcx
    jz      .out
    cmp     byte [rdx], '.'
    je      .below
    test    r9d, r9d
    jz      .plain                          ; a permitted base: names within it only
    ; an excluded base B, a name "*.Y": B = "L.Y" for one label L?
    cmp     rsi, 2
    jb      .plain
    cmp     word [rdi], '*.'
    jne     .plain                          ; no wildcard
    lea     r8, [rsi - 2]                   ; |Y|
    lea     r9, [r8 + 2]
    cmp     rcx, r9
    jb      .plain                          ; B shorter than "L.Y" with a label of one octet
    mov     r10, rcx
    sub     r10, r8                         ; |L| + 1: B's octets before Y
    cmp     byte [rdx + r10 - 1], '.'
    jne     .plain                          ; B does not end with ".Y" on a label boundary
    xor     r11d, r11d                      ; L: no '.' in it (one label, not more)
.label:
    cmp     byte [rdx + r11], '.'
    je      .plain
    inc     r11
    lea     r9, [r11 + 1]
    cmp     r9, r10
    jb      .label
    ; B's tail is Y (ASCII case ignored): the wildcard may stand for B. pv_ends_with clobbers
    ; rdi, rdx and rcx, which the plain rule below needs again: kept on the stack
    push    rdi
    push    rsi
    push    rdx
    push    rcx
    sub     rsp, 8                          ; (4 pushes + 8: rsp 16-aligned at the call)
    lea     rdi, [rdx + r10]                ; Y as B holds it
    mov     rsi, r8
    mov     rdx, [rsp + 32]                 ; the name (pushed first) ...
    add     rdx, 2                          ; ... past its "*."
    mov     rcx, r8
    call    pv_ends_with                    ; (equal lengths: the same name)
    add     rsp, 8
    pop     rcx
    pop     rdx
    pop     rsi
    pop     rdi
    test    eax, eax
    jnz     .out                            ; (eax 1: inside the excluded subtree)
    mov     eax, 1
.plain:
    cmp     rsi, rcx
    je      pv_ends_with                    ; the same length: the same name
    jb      .no
    mov     rax, rsi
    sub     rax, rcx
    cmp     byte [rdi + rax - 1], '.'
    jne     .no                             ; "xexample.com" is not below "example.com"
    jmp     pv_ends_with
.below:
    cmp     rsi, rcx
    jbe     .no
    jmp     pv_ends_with
.no:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; pv_mail_match: an rfc822Name and a base (4.2.1.10): a base with an '@' is one mailbox (the
;   local part the same octets, the host the same ignoring ASCII case); a base with a leading
;   "." admits the mailboxes of the domains below it; another base, the mailboxes of that host;
;   a base of no octets, every mailbox. The name's host follows its last '@' (a quoted local
;   part may hold one); a name without '@' is no mailbox and matches nothing. -> eax 1 / 0.
;   Clobbers rcx, rdx, rdi, rsi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_mail_match:
    mov     eax, 1
    test    rcx, rcx
    jz      .out
    mov     r8, rsi
.name_at:
    test    r8, r8
    jz      .no
    dec     r8
    cmp     byte [rdi + r8], '@'
    jne     .name_at                        ; r8: the name's last '@'
    mov     r9, rcx
.base_at:
    test    r9, r9
    jz      .host
    dec     r9
    cmp     byte [rdx + r9], '@'
    jne     .base_at
    ; a mailbox: the local parts the same octets
    cmp     r8, r9
    jne     .no
    xor     r10d, r10d
.local:
    cmp     r10, r8
    jae     .local_same
    movzx   r11d, byte [rdi + r10]
    cmp     r11b, [rdx + r10]
    jne     .no
    inc     r10
    jmp     .local
.local_same:
    ; then the hosts, of one length and equal ignoring case
    lea     rdi, [rdi + r8 + 1]
    sub     rsi, r8
    dec     rsi
    lea     rdx, [rdx + r9 + 1]
    sub     rcx, r9
    dec     rcx
    cmp     rsi, rcx
    jne     .no
    jmp     pv_ends_with
.host:
    lea     rdi, [rdi + r8 + 1]             ; the name's host
    sub     rsi, r8
    dec     rsi
    cmp     byte [rdx], '.'
    je      .below
    cmp     rsi, rcx
    jne     .no
    jmp     pv_ends_with                    ; that host
.below:
    cmp     rsi, rcx
    jbe     .no
    jmp     pv_ends_with                    ; a domain below the base
.no:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; pv_smtp_match: (M3 step 10a) rdi/rsi = an SmtpUTF8Mailbox's domain (pv_names took it after the
;   mailbox's last '@'), rdx/rcx = an rfc822Name base -> eax 1 when the base admits it as RFC
;   9598 6 compares them, else 0. The base's local part and '@' are stripped too (a mailbox base
;   names its domain here: 9598 deprecates local parts in constraints, and an SmtpUTF8Mailbox's
;   UTF-8 local part could never equal an rfc822Name's ASCII one); a base domain with a leading
;   "." admits the domains that end with it (that "." included), another base that domain
;   alone - both ignoring ASCII case, as 9598's setup lowercases A-labels and NR-LDH labels
;   before comparing octet for octet; a base of no octets admits every mailbox (as pv_mail_match
;   reads one), and a base that is a local part with nothing after its '@' admits none. No
;   character is a wildcard (9598 5): a '*' compares as itself. Clobbers rcx, rdx, rdi, rsi,
;   r8-r10 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_smtp_match:
    mov     eax, 1
    test    rcx, rcx
    jz      .out                            ; no octets: every mailbox
    mov     r8, rcx
.at:
    dec     r8
    cmp     byte [rdx + r8], '@'
    je      .strip
    test    r8, r8
    jnz     .at
    jmp     .domain                         ; no '@': the base is a domain already
.strip:
    lea     rdx, [rdx + r8 + 1]             ; the base's domain: after its last '@'
    sub     rcx, r8
    dec     rcx
    jz      .no                             ; nothing after it: no domain to admit
.domain:
    cmp     byte [rdx], '.'
    je      .below
    cmp     rsi, rcx
    jne     .no
    jmp     pv_ends_with                    ; that domain, whole
.below:
    cmp     rsi, rcx
    jbe     .no
    jmp     pv_ends_with                    ; a domain below it: its suffix, the "." included
.no:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; pv_uri_host: rdi = a uniformResourceIdentifier, rsi = its length -> rax = its host, rdx = the
;   host's length; rdx 0 when the URI has no host 4.2.1.10 can compare - no authority (no
;   "scheme://"), an empty host, an IP literal ('['), or an IPv4 address (digits and dots alone):
;   "a host name specified as a fully qualified domain name" is what URI constraints name, and a
;   URI without one refuses its certificate under them (4.2.1.10, RFC5280-4.2.1.10-p6#4). The
;   authority ends at '/', '?', '#' or the URI's end; its userinfo (to its last '@') and port
;   (from the host's ':') are left out. Clobbers rcx, r8-r10 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_uri_host:
    xor     r8d, r8d
.scheme:
    cmp     r8, rsi
    jae     .none
    cmp     byte [rdi + r8], ':'
    je      .colon
    inc     r8
    jmp     .scheme
.colon:
    lea     r9, [r8 + 3]                    ; past "://"
    cmp     r9, rsi
    ja      .none
    cmp     byte [rdi + r8 + 1], '/'
    jne     .none
    cmp     byte [rdi + r8 + 2], '/'
    jne     .none
    mov     r8, r9                          ; the authority: [r9, r8)
.authority:
    cmp     r8, rsi
    jae     .authority_end
    movzx   eax, byte [rdi + r8]
    cmp     al, '/'
    je      .authority_end
    cmp     al, '?'
    je      .authority_end
    cmp     al, '#'
    je      .authority_end
    inc     r8
    jmp     .authority
.authority_end:
    mov     r10, r8                         ; its userinfo: to its last '@'
.userinfo:
    cmp     r10, r9
    jbe     .host
    dec     r10
    cmp     byte [rdi + r10], '@'
    jne     .userinfo
    lea     r9, [r10 + 1]
.host:
    cmp     r9, r8
    jae     .none                           ; an empty host
    cmp     byte [rdi + r9], '['
    je      .none                           ; an IP literal
    mov     r10, r9                         ; the host: to the port's ':'
    mov     ecx, 1                          ; 1 while it is digits and dots alone
.port:
    cmp     r10, r8
    jae     .host_end
    movzx   eax, byte [rdi + r10]
    cmp     al, ':'
    je      .host_end
    cmp     al, '.'
    je      .numeric
    sub     al, '0'
    cmp     al, 9
    jbe     .numeric
    xor     ecx, ecx                        ; a letter or another character: a name
.numeric:
    inc     r10
    jmp     .port
.host_end:
    lea     rax, [rdi + r9]
    mov     rdx, r10
    sub     rdx, r9
    test    ecx, ecx
    jz      .out                            ; a name (not empty: its first octet is no ':' then)
.none:
    xor     edx, edx                        ; (empty, or an IPv4 address)
.out:
    ret

; -----------------------------------------------------------------------------
; pv_uri_match: a uniformResourceIdentifier and a base (4.2.1.10: the constraint applies to the
;   URI's host, pv_uri_host's): a base with a leading "." admits the hosts below it, another base
;   that host alone (ASCII case ignored), a base of no octets every URI. A URI without such a
;   host matches no base (pv_names refuses it before any base is asked). -> eax 1 / 0.
;   Clobbers rcx, rdx, rdi, rsi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_uri_match:
    mov     eax, 1
    test    rcx, rcx
    jz      .out
    push    rdx                             ; the base, across pv_uri_host
    push    rcx
    call    pv_uri_host
    pop     rcx
    pop     r11
    test    rdx, rdx
    jz      .no
    mov     rdi, rax                        ; the host
    mov     rsi, rdx
    mov     rdx, r11
    cmp     byte [rdx], '.'
    je      .below
    cmp     rsi, rcx
    jne     .no
    jmp     pv_ends_with
.below:
    cmp     rsi, rcx
    jbe     .no
    jmp     pv_ends_with
.no:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; pv_ip_match: an iPAddress (4 or 16 octets) and a base (its address and mask: 8 or 32) -> eax
;   1 when the base's mask keeps the same bits of both, 0 when not or when the families differ.
;   Clobbers r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
pv_ip_match:
    xor     eax, eax
    lea     r8, [rsi + rsi]
    cmp     r8, rcx
    jne     .out
    lea     r11, [rdx + rsi]                ; the base's mask, after its address
    xor     r8d, r8d
.octet:
    cmp     r8, rsi
    jae     .yes
    movzx   r9d, byte [rdi + r8]
    movzx   r10d, byte [rdx + r8]
    xor     r9d, r10d
    and     r9b, [r11 + r8]                 ; the bits the mask keeps
    jnz     .out
    inc     r8
    jmp     .octet
.yes:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; pv_dn_match: rdi/rsi = a name's canonical form (W's scratch A), rdx/rcx = a base Name's DER ->
;   eax 1 when the base's RDNs begin the name's (their canonical forms' contents, compared as
;   octets: whole RDN encodings, so a prefix is a prefix of RDNs), 0 when not, -1 when the
;   base's canonical form cannot be made (past 8 KiB or 64 RDNs). rbx = W.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
pv_dn_match:
    push    rbp
    push    r12
    push    r13                             ; (3 pushes: aligned)
    mov     r12, rdi
    mov     r13, rsi
    mov     rdi, [rbx + PW_CANON_B]
    mov     esi, PV_CANON_MAX
    call    httpasm_name_canonical          ; (rdx, rcx: the base)
    test    rax, rax
    js      .bad
    mov     rdi, [rbx + PW_CANON_B]
    mov     rsi, rax
    call    pv_der_contents
    mov     rbp, rax                        ; the base's RDNs
    mov     r8, rdx
    mov     rdi, r12
    mov     rsi, r13
    call    pv_der_contents                 ; the name's (rax, rdx)
    xor     ecx, ecx
    cmp     r8, rdx
    ja      .no                             ; more RDN octets than the name has
    test    r8, r8
    jz      .yes                            ; no RDN: the base admits every name
    mov     rdi, rax
    mov     rsi, rbp
    mov     rcx, r8
    repe    cmpsb
    jne     .no
.yes:
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
    jmp     .out
.bad:
    mov     eax, -1
.out:
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_der_contents: rdi = a DER element the library wrote (a canonical Name: definite length,
;   at most two length octets), rsi = its length -> rax = its contents, rdx = their length.
;   Clobbers the flags.
; -----------------------------------------------------------------------------
align 16
pv_der_contents:
    movzx   edx, byte [rdi + 1]
    lea     rax, [rdi + 2]
    cmp     edx, 0x80
    jb      .out                            ; the short form
    cmp     edx, 0x81
    jne     .two
    movzx   edx, byte [rdi + 2]
    lea     rax, [rdi + 3]
    jmp     .out
.two:
    movzx   edx, word [rdi + 2]
    rol     dx, 8                           ; big-endian
    lea     rax, [rdi + 4]
.out:
    ret

; -----------------------------------------------------------------------------
; pv_oid_eq: rdi/esi = an OID's contents, rdx/ecx = another's -> eax 1 when they are the same
;   octets, else 0. Clobbers rcx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
pv_oid_eq:
    xor     eax, eax
    cmp     esi, ecx
    jne     .out
    test    ecx, ecx
    jz      .yes
    mov     rsi, rdx
    repe    cmpsb
    jne     .out
.yes:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; The policy graph (RFC 9618 5; see this file's header for the nodes' form).
; -----------------------------------------------------------------------------

; pv_level: rdi = a depth -> rax = its first node, rdx = its count (deleted ones included).
;   rbx = W. Clobbers the flags.
align 16
pv_level:
    mov     eax, [rbx + PW_LEVELS + rdi * 8]
    mov     edx, [rbx + PW_LEVELS + rdi * 8 + 4]
    shl     rax, PN_SHIFT
    add     rax, [rbx + PW_NODES]
    ret

; pv_node_make: rdi/esi = its valid_policy, edx = its flags, rcx/r8 = its mappings (PNF_MAPPED)
;   -> rax = a new node at depth PW_I (every node is made while its depth's certificate is
;   processed), or 0 when the pool is full. rbx = W. Clobbers r9 and the flags.
align 16
pv_node_make:
    mov     rax, [rbx + PW_NODE_COUNT]
    cmp     rax, HTTPASM_PATH_POLICY_NODES
    jae     .full
    inc     qword [rbx + PW_NODE_COUNT]
    mov     r9, [rbx + PW_I]
    inc     dword [rbx + PW_LEVELS + r9 * 8 + 4]
    shl     rax, PN_SHIFT
    add     rax, [rbx + PW_NODES]
    mov     [rax + PN_OID], rdi
    mov     [rax + PN_OID_LEN], esi
    mov     [rax + PN_FLAGS], edx
    mov     [rax + PN_MAP], rcx
    mov     [rax + PN_MAP_LEN], r8
    ret
.full:
    xor     eax, eax
    ret

; pv_expects: rdi = a node, rsi/edx = a policy -> eax 1 when the policy is in the node's
;   expected_policy_set: its valid_policy (anyPolicy's node: anyPolicy), or for a mapped node
;   a subjectDomainPolicy its certificate's mappings pair with its valid_policy.
;   Clobbers the caller-saved registers.
EX_MAPPING      equ 0                       ; httpasm_policy_mapping (32)
EX_SIZE         equ 32                      ; 5 pushes + 32: aligned

align 16
pv_expects:
    test    dword [rdi + PN_FLAGS], PNF_MAPPED
    jnz     .mapped
    mov     rax, rdi
    mov     ecx, edx
    mov     rdx, rsi
    mov     rdi, [rax + PN_OID]
    mov     esi, [rax + PN_OID_LEN]
    jmp     pv_oid_eq
.mapped:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, EX_SIZE
    mov     r12, rdi
    mov     r13, rsi
    mov     r14d, edx
    mov     rbp, [r12 + PN_MAP]
    mov     r15, [r12 + PN_MAP_LEN]
.next:
    test    r15, r15
    jz      .none
    lea     rdi, [rsp + EX_MAPPING]
    mov     rsi, rbp
    mov     rdx, r15
    call    httpasm_policy_mapping_read
    test    rax, rax
    jle     .none                           ; (httpasm_certificate_extensions read each one)
    add     rbp, rax
    sub     r15, rax
    mov     rdi, [rsp + EX_MAPPING + httpasm_policy_mapping.issuer_domain]
    mov     esi, [rsp + EX_MAPPING + httpasm_policy_mapping.issuer_domain_length]
    mov     rdx, [r12 + PN_OID]
    mov     ecx, [r12 + PN_OID_LEN]
    call    pv_oid_eq
    test    eax, eax
    jz      .next
    mov     rdi, [rsp + EX_MAPPING + httpasm_policy_mapping.subject_domain]
    mov     esi, [rsp + EX_MAPPING + httpasm_policy_mapping.subject_domain_length]
    mov     rdx, r13
    mov     ecx, r14d
    call    pv_oid_eq
    test    eax, eax
    jz      .next
    jmp     .out                            ; (eax 1)
.none:
    xor     eax, eax
.out:
    add     rsp, EX_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; pv_level_expects: rdi = a depth, rsi/edx = a policy -> eax 1 when a node of that depth (not
;   deleted) expects it. Clobbers the caller-saved registers.
align 16
pv_level_expects:
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; (4 pushes + 8: aligned)
    mov     r13, rsi
    mov     r14d, edx
    call    pv_level
    mov     r12, rax
    mov     rbp, rdx
.next:
    test    rbp, rbp
    jz      .none
    test    dword [r12 + PN_FLAGS], PNF_DELETED
    jnz     .skip
    mov     rdi, r12
    mov     rsi, r13
    mov     edx, r14d
    call    pv_expects
    test    eax, eax
    jnz     .out
.skip:
    add     r12, PN_SIZE
    dec     rbp
    jmp     .next
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; pv_level_find: rdi = a depth, rsi/edx = a policy -> rax = the node of that depth (not deleted)
;   whose valid_policy it is, or 0. Clobbers the caller-saved registers.
align 16
pv_level_find:
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13, rsi
    mov     r14d, edx
    call    pv_level
    mov     r12, rax
    mov     rbp, rdx
.next:
    test    rbp, rbp
    jz      .none
    test    dword [r12 + PN_FLAGS], PNF_DELETED
    jnz     .skip
    mov     rdi, [r12 + PN_OID]
    mov     esi, [r12 + PN_OID_LEN]
    mov     rdx, r13
    mov     ecx, r14d
    call    pv_oid_eq
    test    eax, eax
    jz      .skip
    mov     rax, r12
    jmp     .out
.skip:
    add     r12, PN_SIZE
    dec     rbp
    jmp     .next
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; pv_level_any: rdi = a depth -> rax = its anyPolicy node (not deleted), or 0. rbx = W.
;   Clobbers rcx, rdx and the flags.
align 16
pv_level_any:
    call    pv_level
.next:
    test    rdx, rdx
    jz      .none
    mov     ecx, [rax + PN_FLAGS]
    and     ecx, PNF_ANY | PNF_DELETED
    cmp     ecx, PNF_ANY
    je      .out
    add     rax, PN_SIZE
    dec     rdx
    jmp     .next
.none:
    xor     eax, eax
.out:
    ret

; pv_has_child: rdi = a node of depth d, esi = d -> eax 1 when a node of depth d + 1 (not
;   deleted) has it for a parent: the anyPolicy node's children are the nodes made through it
;   (PNF_VIA_ANY) and the anyPolicy node below; any node's, the nodes whose valid_policy its
;   expected_policy_set holds (RFC 9618's parents, which are never stored).
;   Clobbers the caller-saved registers.
align 16
pv_has_child:
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13, rdi
    lea     edi, [rsi + 1]
    call    pv_level
    mov     r12, rax
    mov     rbp, rdx
.next:
    test    rbp, rbp
    jz      .none
    mov     eax, [r12 + PN_FLAGS]
    test    eax, PNF_DELETED
    jnz     .skip
    test    eax, PNF_ANY | PNF_VIA_ANY
    jz      .expected
    test    dword [r13 + PN_FLAGS], PNF_ANY ; (its one parent: the anyPolicy node)
    jnz     .yes
    jmp     .skip
.expected:
    mov     rdi, r13
    mov     rsi, [r12 + PN_OID]
    mov     edx, [r12 + PN_OID_LEN]
    call    pv_expects
    test    eax, eax
    jnz     .yes
.skip:
    add     r12, PN_SIZE
    dec     rbp
    jmp     .next
.yes:
    mov     eax, 1
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; pv_prune: rdi = i -> every node of depth i - 1 or less without a child deleted, from i - 1
;   up (a node deleted can leave its parent childless: RFC 9618's repeat), then the graph NULL
;   when depth i holds no node. rbx = W. Clobbers the caller-saved registers.
align 16
pv_prune:
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, 8
    mov     r14, rdi                        ; i
    mov     r13, rdi                        ; the depth below the one pruned
.depth:
    test    r13, r13
    jz      .verdict
    dec     r13                             ; d = i - 1 ... 0
    mov     rdi, r13
    call    pv_level
    mov     r12, rax
    mov     rbp, rdx
.node:
    test    rbp, rbp
    jz      .depth
    test    dword [r12 + PN_FLAGS], PNF_DELETED
    jnz     .skip
    mov     rdi, r12
    mov     esi, r13d
    call    pv_has_child
    test    eax, eax
    jnz     .skip
    or      dword [r12 + PN_FLAGS], PNF_DELETED
.skip:
    add     r12, PN_SIZE
    dec     rbp
    jmp     .node
.verdict:
    mov     rdi, r14
    call    pv_level
.live:
    test    rdx, rdx
    jz      .null
    test    dword [rax + PN_FLAGS], PNF_DELETED
    jz      .out                            ; depth i has a node: the graph stands
    add     rax, PN_SIZE
    dec     rdx
    jmp     .live
.null:
    mov     qword [rbx + PW_GRAPH], 0
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_policy_cert: RFC 5280 6.1.3 (d)-(f) as RFC 9618 5.2-5.3 has them, for the certificate in
;   slot r13 (index r14; depth PW_I): (d)(1) each policy it asserts (not anyPolicy) a node when
;   a node above expects it, else when the anyPolicy node above exists (PNF_VIA_ANY); (d)(2)
;   its anyPolicy, when inhibit_anyPolicy > 0 or it is self-issued and not the end entity,
;   carries down every policy the depth above expects that has no node yet; (d)(3) the
;   childless nodes above pruned; (e) no certificatePolicies: the graph NULL; (f) explicit_policy
;   > 0 or a graph, else HTTPASM_PATH_ERROR_POLICY. rbx = W -> eax 0 or the error.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PP_INFO         equ 0                       ; httpasm_policy_information (40)
PP_ANY          equ 40                      ; the certificate asserts anyPolicy
PP_SIZE         equ 48                      ; 3 pushes + 48: aligned

align 16
pv_policy_cert:
    push    rbp
    push    r12
    push    r15
    sub     rsp, PP_SIZE
    test    dword [r13 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_CERTIFICATE_POLICIES
    jz      .no_policies
    cmp     qword [rbx + PW_GRAPH], 0
    je      .verdict                        ; (d) on a NULL graph: nothing to grow
    mov     rax, [rbx + PW_I]
    mov     ecx, [rbx + PW_NODE_COUNT]
    mov     [rbx + PW_LEVELS + rax * 8], ecx
    mov     dword [rbx + PW_LEVELS + rax * 8 + 4], 0
    mov     qword [rsp + PP_ANY], 0
    mov     r12, [r13 + CS_EXT + httpasm_x509_extensions.policies]
    mov     r15, [r13 + CS_EXT + httpasm_x509_extensions.policies_length]
.policy:
    test    r15, r15
    jz      .any_policy
    lea     rdi, [rsp + PP_INFO]
    mov     rsi, r12
    mov     rdx, r15
    call    httpasm_policy_read
    test    rax, rax
    jle     .work                           ; (httpasm_certificate_extensions read each one)
    add     r12, rax
    sub     r15, rax
    cmp     dword [rsp + PP_INFO + httpasm_policy_information.any_policy], 0
    je      .one
    mov     qword [rsp + PP_ANY], 1
    jmp     .policy
.one:
    ; (d)(1)(i): parents, the nodes above that expect it
    mov     rdi, [rbx + PW_I]
    dec     rdi
    mov     rsi, [rsp + PP_INFO + httpasm_policy_information.id]
    mov     edx, [rsp + PP_INFO + httpasm_policy_information.id_length]
    call    pv_level_expects
    xor     ebp, ebp
    test    eax, eax
    jnz     .make
    ; (ii): else the anyPolicy node above, its one parent
    mov     rdi, [rbx + PW_I]
    dec     rdi
    call    pv_level_any
    test    rax, rax
    jz      .policy                         ; no parent: no node
    mov     ebp, PNF_VIA_ANY
.make:
    mov     rdi, [rsp + PP_INFO + httpasm_policy_information.id]
    mov     esi, [rsp + PP_INFO + httpasm_policy_information.id_length]
    mov     edx, ebp
    xor     ecx, ecx
    xor     r8d, r8d
    call    pv_node_make
    test    rax, rax
    jz      .work
    jmp     .policy
.any_policy:
    ; (d)(2)
    cmp     qword [rsp + PP_ANY], 0
    je      .prune
    cmp     qword [rbx + PW_INHIBIT_ANY], 0
    ja      .expand
    test    r14, r14
    jz      .prune                          ; the end entity: (b) needs i < n
    test    dword [r13 + CS_FLAGS], CSF_SELF_ISSUED
    jz      .prune
.expand:
    call    pv_expand
    test    eax, eax
    jnz     .out
.prune:
    ; (d)(3)
    mov     rdi, [rbx + PW_I]
    call    pv_prune
    jmp     .verdict
.no_policies:
    mov     qword [rbx + PW_GRAPH], 0       ; (e)
.verdict:
    ; (f)
    xor     eax, eax
    cmp     qword [rbx + PW_EXPLICIT], 0
    ja      .out
    cmp     qword [rbx + PW_GRAPH], 0
    jne     .out
    mov     eax, HTTPASM_PATH_ERROR_POLICY
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
.out:
    add     rsp, PP_SIZE
    pop     r15
    pop     r12
    pop     rbp
    ret

; pv_expand: (d)(2) - for every node of depth i - 1 (not deleted) and every policy its
;   expected_policy_set holds (anyPolicy included), a node of depth i when none has it yet: the
;   anyPolicy node (PNF_ANY) for anyPolicy, else a node whose parents are the nodes expecting
;   it. rbx = W -> eax 0 or HTTPASM_PATH_ERROR_WORK. Clobbers the caller-saved registers.
XP_MAPPING      equ 0                       ; httpasm_policy_mapping (32)
XP_SIZE         equ 32                      ; 5 pushes + 32: aligned

align 16
pv_expand:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, XP_SIZE
    mov     rdi, [rbx + PW_I]
    dec     rdi
    call    pv_level
    mov     r12, rax                        ; depth i - 1's nodes (the pool only grows after them)
    mov     r13, rdx
.node:
    test    r13, r13
    jz      .ok
    test    dword [r12 + PN_FLAGS], PNF_DELETED
    jnz     .skip
    test    dword [r12 + PN_FLAGS], PNF_MAPPED
    jnz     .mapped
    mov     rdi, [r12 + PN_OID]
    mov     esi, [r12 + PN_OID_LEN]
    call    pv_expand_one
    test    eax, eax
    jnz     .out
    jmp     .skip
.mapped:
    mov     rbp, [r12 + PN_MAP]
    mov     r14, [r12 + PN_MAP_LEN]
.mapping:
    test    r14, r14
    jz      .skip
    lea     rdi, [rsp + XP_MAPPING]
    mov     rsi, rbp
    mov     rdx, r14
    call    httpasm_policy_mapping_read
    test    rax, rax
    jle     .skip                           ; (httpasm_certificate_extensions read each one)
    add     rbp, rax
    sub     r14, rax
    mov     rdi, [rsp + XP_MAPPING + httpasm_policy_mapping.issuer_domain]
    mov     esi, [rsp + XP_MAPPING + httpasm_policy_mapping.issuer_domain_length]
    mov     rdx, [r12 + PN_OID]
    mov     ecx, [r12 + PN_OID_LEN]
    call    pv_oid_eq
    test    eax, eax
    jz      .mapping
    mov     rdi, [rsp + XP_MAPPING + httpasm_policy_mapping.subject_domain]
    mov     esi, [rsp + XP_MAPPING + httpasm_policy_mapping.subject_domain_length]
    call    pv_expand_one
    test    eax, eax
    jnz     .out
    jmp     .mapping
.skip:
    add     r12, PN_SIZE
    dec     r13
    jmp     .node
.ok:
    xor     eax, eax
.out:
    add     rsp, XP_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

; pv_expand_one: rdi/esi = a policy -> a node of depth i for it when none has it yet (anyPolicy:
;   the anyPolicy node). rbx = W -> eax 0 or HTTPASM_PATH_ERROR_WORK.
;   Clobbers the caller-saved registers.
align 16
pv_expand_one:
    push    rbp
    push    r12
    push    r13                             ; (3 pushes: aligned)
    mov     r12, rdi
    mov     r13d, esi
    mov     rdi, [rbx + PW_I]
    mov     rsi, r12
    mov     edx, r13d
    call    pv_level_find
    test    rax, rax
    jnz     .ok                             ; depth i has it
    mov     rdi, r12
    mov     esi, r13d
    lea     rdx, [rel pv_any_policy]
    mov     ecx, 4
    call    pv_oid_eq
    xor     edx, edx
    test    eax, eax
    jz      .make
    mov     edx, PNF_ANY
.make:
    mov     rdi, r12
    mov     esi, r13d
    xor     ecx, ecx
    xor     r8d, r8d
    call    pv_node_make
    test    rax, rax
    jz      .work
.ok:
    xor     eax, eax
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
.out:
    pop     r13
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_policy_map: RFC 5280 6.1.4 (b) as RFC 9618 5.4 has it, for the certificate in slot r13
;   (depth PW_I, not the end entity): with policy_mapping > 0, each issuerDomainPolicy's node
;   of depth i becomes mapped (its expected_policy_set its subject domains), or - with no such
;   node but the anyPolicy node of depth i - a mapped node through the anyPolicy node above;
;   with policy_mapping 0, each issuerDomainPolicy's node is deleted and the graph pruned.
;   rbx = W -> eax 0 or HTTPASM_PATH_ERROR_WORK. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PM_MAPPING      equ 0                       ; httpasm_policy_mapping (32)
PM_SIZE         equ 32                      ; 3 pushes + 32: aligned

align 16
pv_policy_map:
    push    rbp
    push    r12
    push    r15
    sub     rsp, PM_SIZE
    xor     eax, eax
    cmp     qword [rbx + PW_GRAPH], 0
    je      .out
    test    dword [r13 + CS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_POLICY_MAPPINGS
    jz      .out
    mov     r12, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings]
    mov     r15, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings_length]
.mapping:
    test    r15, r15
    jz      .mapped
    lea     rdi, [rsp + PM_MAPPING]
    mov     rsi, r12
    mov     rdx, r15
    call    httpasm_policy_mapping_read
    test    rax, rax
    jle     .work                           ; (httpasm_certificate_extensions read each one)
    add     r12, rax
    sub     r15, rax
    mov     rdi, [rbx + PW_I]
    mov     rsi, [rsp + PM_MAPPING + httpasm_policy_mapping.issuer_domain]
    mov     edx, [rsp + PM_MAPPING + httpasm_policy_mapping.issuer_domain_length]
    call    pv_level_find
    cmp     qword [rbx + PW_MAPPING], 0
    je      .delete
    test    rax, rax
    jz      .through_any
    ; (b)(1): its node maps (every mapping of its issuer domain: pv_expects reads them all)
    or      dword [rax + PN_FLAGS], PNF_MAPPED
    mov     rcx, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings]
    mov     [rax + PN_MAP], rcx
    mov     rcx, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings_length]
    mov     [rax + PN_MAP_LEN], rcx
    jmp     .mapping
.through_any:
    ; (b)(1): no node of it, but depth i's anyPolicy node: a mapped child of the anyPolicy node
    ; above (made once: the next mapping of the same issuer domain finds it)
    mov     rdi, [rbx + PW_I]
    call    pv_level_any
    test    rax, rax
    jz      .mapping
    mov     rdi, [rsp + PM_MAPPING + httpasm_policy_mapping.issuer_domain]
    mov     esi, [rsp + PM_MAPPING + httpasm_policy_mapping.issuer_domain_length]
    mov     edx, PNF_MAPPED | PNF_VIA_ANY
    mov     rcx, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings]
    mov     r8, [r13 + CS_EXT + httpasm_x509_extensions.policy_mappings_length]
    call    pv_node_make
    test    rax, rax
    jz      .work
    jmp     .mapping
.delete:
    ; (b)(2): policy_mapping 0 - the node goes
    test    rax, rax
    jz      .mapping
    or      dword [rax + PN_FLAGS], PNF_DELETED
    jmp     .mapping
.mapped:
    xor     eax, eax
    cmp     qword [rbx + PW_MAPPING], 0
    jne     .out
    mov     rdi, [rbx + PW_I]
    call    pv_prune                        ; (b)(2)'s pruning
    xor     eax, eax
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
.out:
    add     rsp, PM_SIZE
    pop     r15
    pop     r12
    pop     rbp
    ret

; -----------------------------------------------------------------------------
; pv_policy_end: RFC 5280 6.1.5 (g) as RFC 9618 5.5 has it - the authority-constrained policy
;   set (each live node not anyPolicy whose one parent is the anyPolicy node above, once each;
;   anyPolicy when depth n has its node), then the user-constrained set (any-policy keeps it;
;   else only the user's policies stay, and anyPolicy in the authority's set brings each of the
;   user's), written to W's entries and the result; the verdict: explicit_policy > 0 or a
;   non-empty set, else HTTPASM_PATH_ERROR_POLICY. Qualifiers are left out (9618 4.2).
;   rbx = W -> eax 0 or the error. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PE_ELEMENT      equ 0                       ; httpasm_asn1 (32)
PE_SIZE         equ 32                      ; 5 pushes + 32: aligned

align 16
pv_policy_end:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PE_SIZE
    xor     r13d, r13d                      ; the set's entries
    xor     r14d, r14d                      ; anyPolicy in it
    cmp     qword [rbx + PW_GRAPH], 0
    je      .user
    mov     rbp, [rbx + PW_NODES]
    mov     r15, [rbx + PW_NODE_COUNT]
.node:
    test    r15, r15
    jz      .depth_n
    mov     eax, [rbp + PN_FLAGS]
    and     eax, PNF_DELETED | PNF_ANY | PNF_VIA_ANY
    cmp     eax, PNF_VIA_ANY
    jne     .next_node
    mov     rdi, [rbp + PN_OID]
    mov     esi, [rbp + PN_OID_LEN]
    call    .add
    test    eax, eax
    jnz     .work
.next_node:
    add     rbp, PN_SIZE
    dec     r15
    jmp     .node
.depth_n:
    mov     rdi, [rbx + PW_COUNT]
    call    pv_level_any
    test    rax, rax
    setnz   r14b
.user:
    cmp     qword [rbx + PW_USER_ANY], 0
    jne     .answer                         ; any-policy: the authority's set
    ; only the user's policies stay (anyPolicy among the authority's: removed, but each of the
    ; user's policies joins instead)
    xor     r12d, r12d                      ; read index
    xor     ebp, ebp                        ; write index
.filter:
    cmp     r12, r13
    jae     .filtered
    mov     rax, r12
    shl     rax, 4
    add     rax, [rbx + PW_OUT]
    mov     rdi, [rax + httpasm_path_policy.id]
    mov     esi, [rax + httpasm_path_policy.id_length]
    call    .user_has
    test    eax, eax
    jz      .dropped
    mov     rax, r12
    shl     rax, 4
    add     rax, [rbx + PW_OUT]
    mov     rcx, rbp
    shl     rcx, 4
    add     rcx, [rbx + PW_OUT]
    movdqu  xmm0, [rax]
    movdqu  [rcx], xmm0
    inc     rbp
.dropped:
    inc     r12
    jmp     .filter
.filtered:
    mov     r13, rbp
    test    r14, r14
    jz      .answer
    xor     r14d, r14d                      ; anyPolicy is not the user's
    mov     rax, [rbx + PW_OPTIONS]
    mov     r12, [rax + httpasm_path_options.policies]
    mov     r15, [rax + httpasm_path_options.policies_length]
.user_policy:
    test    r15, r15
    jz      .answer
    lea     rdi, [rsp + PE_ELEMENT]
    mov     rsi, r12
    mov     rdx, r15
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read               ; (pv_user_policies checked each one)
    test    eax, eax
    jnz     .answer
    mov     rax, [rsp + PE_ELEMENT + httpasm_asn1.length]
    add     r12, rax
    sub     r15, rax
    mov     rdi, [rsp + PE_ELEMENT + httpasm_asn1.content]
    mov     esi, [rsp + PE_ELEMENT + httpasm_asn1.content_length]
    call    .add
    test    eax, eax
    jnz     .work
    jmp     .user_policy
.answer:
    mov     rdx, [rbx + PW_RESULT]
    mov     [rdx + httpasm_path_result.policy_count], r13d
    xor     eax, eax
    test    r13, r13
    jz      .no_entries
    mov     rax, [rbx + PW_OUT]
.no_entries:
    mov     [rdx + httpasm_path_result.policies], rax
    mov     [rdx + httpasm_path_result.flags], r14d     ; (HTTPASM_PATH_ANY_POLICY: 1)
    xor     eax, eax
    cmp     qword [rbx + PW_EXPLICIT], 0
    ja      .out
    test    r13, r13
    jnz     .out
    test    r14, r14
    jnz     .out
    mov     eax, HTTPASM_PATH_ERROR_POLICY
    jmp     .out
.work:
    mov     eax, HTTPASM_PATH_ERROR_WORK
.out:
    add     rsp, PE_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret

    ; .add: rdi/esi = a policy -> its entry appended unless the set holds it (eax 0), or eax -1
    ; when the entries are full. Uses r13 (the count); clobbers the caller-saved registers.
.add:
    push    r12
    push    rbp
    push    rdi
    push    rsi
    sub     rsp, 8
    xor     r12d, r12d
.add_seen:
    cmp     r12, r13
    jae     .add_new
    mov     rax, r12
    shl     rax, 4
    add     rax, [rbx + PW_OUT]
    mov     rdi, [rax + httpasm_path_policy.id]
    mov     esi, [rax + httpasm_path_policy.id_length]
    mov     rdx, [rsp + 16]
    mov     ecx, [rsp + 8]
    call    pv_oid_eq
    test    eax, eax
    jnz     .add_ok                         ; held already
    inc     r12
    jmp     .add_seen
.add_new:
    mov     eax, -1
    cmp     r13, HTTPASM_PATH_POLICY_NODES
    jae     .add_out
    mov     rax, r13
    shl     rax, 4
    add     rax, [rbx + PW_OUT]
    mov     rcx, [rsp + 16]
    mov     [rax + httpasm_path_policy.id], rcx
    mov     ecx, [rsp + 8]
    mov     [rax + httpasm_path_policy.id_length], rcx
    inc     r13
.add_ok:
    xor     eax, eax
.add_out:
    add     rsp, 8
    pop     rsi
    pop     rdi
    pop     rbp
    pop     r12
    ret

    ; .user_has: rdi/esi = a policy -> eax 1 when the user-initial-policy-set holds it.
    ; Clobbers the caller-saved registers.
.user_has:
    push    r12
    push    r15
    push    rdi
    push    rsi
    sub     rsp, 40                         ; (a httpasm_asn1: 32; aligned at the calls)
    mov     rax, [rbx + PW_OPTIONS]
    mov     r12, [rax + httpasm_path_options.policies]
    mov     r15, [rax + httpasm_path_options.policies_length]
.user_next:
    test    r15, r15
    jz      .user_none
    mov     rdi, rsp
    mov     rsi, r12
    mov     rdx, r15
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .user_none
    mov     rax, [rsp + httpasm_asn1.length]
    add     r12, rax
    sub     r15, rax
    mov     rdi, [rsp + httpasm_asn1.content]
    mov     esi, [rsp + httpasm_asn1.content_length]
    mov     rdx, [rsp + 48]
    mov     ecx, [rsp + 40]
    call    pv_oid_eq
    test    eax, eax
    jnz     .user_out
    jmp     .user_next
.user_none:
    xor     eax, eax
.user_out:
    add     rsp, 40
    pop     rsi
    pop     rdi
    pop     r15
    pop     r12
    ret
.end:
