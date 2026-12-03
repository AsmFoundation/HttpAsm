; =============================================================================
; asn1/revocation.asm - a certificate's revocation status from a CRL store (M3 step 7a): RFC 5280
; 6.3's CRL processing, as path validation (asn1/path.asm) asks it of each certificate it judges,
; with RFC 10007's update of 6.3.3 (f) and RFC 9608 4's exemptions.
;
; The algorithm (6.3.3), for one certificate, with the context asn1/revocation.inc describes:
;   - not judged at all when the certificate carries noRevAvail or ocsp-nocheck (RFC 9608 4:
;     6.1.3 (a)(3) is skipped for it);
;   - for each distribution point of its cRLDistributionPoints, then for the point 6.3.3's last
;     step makes of its issuer (no reasons, no cRLIssuer, named by the issuer and its
;     issuerAltName), the CRLs of the point's CRL issuer: the certificate's issuer (the CRLs
;     indexed under its canonical form, so one hash and a comparison find them), or the
;     cRLIssuer's directoryName when the point names one - an indirect CRL, taken only when its
;     issuer is a CA of the path above the certificate or the anchor (its key then known, its path
;     the certificate's own: 6.3.3 (f)'s "the same trust anchor"), and only when the CRL says it is
;     indirect ((b)(1));
;   - the complete CRLs consulted are those covering the certificate ((b)(2)): the issuing
;     distribution point's name meeting the point's (rv_idp_meets), onlyContainsUserCerts not for a
;     CA, onlyContainsCACerts only for one; (d) their reasons the IDP's onlySomeReasons and the
;     point's reasons in common; not under HTTPASM_PATH_STRICT when one breaks the profile; (f) the
;     issuer's certificate, when v3, carrying keyUsage with cRLSign (RFC 10007), unless the issuer
;     is an anchor taken as given;
;   - first, the listing in every one of them, current or not (a binary search: asn1/crlstore.asm's
;     ha_crl_find): listed with a reason other than certificateHold or removeFromCRL, the
;     certificate is REVOKED once that CRL's signature verifies (revocation is permanent: a CRL
;     issuer conforming to the profile lists a revoked certificate until it expires, so a stale
;     listing is what a current CRL would say, and an attacker who withholds newer CRLs cannot take
;     it back) - whatever order the store's CRLs were added in, so an older CRL added after a newer
;     one hides nothing; a CRL not current is otherwise passed over, its signature not verified
;     (the costliest step, spared);
;   - then the current ones, newest thisUpdate first (OpenSSL's choice; of a tie, the one added
;     last), each while (e) it covers some reason not yet covered: its signature verified ((g): -4
;     an algorithm the library does not verify); the newest current delta CRL of its scope searched
;     first ((c), (h), (i): rv_delta), then the complete CRL ((j)); removeFromCRL releases ((k)),
;     certificateHold revokes while the newest CRL lists it; its reasons added to the mask ((l));
;     every reason covered: UNREVOKED.
;   Not determined after every point: UNDETERMINED, with the most specific reason a CRL was passed
;   over (HTTPASM_REVOCATION_WHY_*: the highest value seen; SCOPE at least when reasons were left
;   uncovered).
;
; One departure from 6.3.3's letter, on the side of revocation: a complete CRL that lists the
; certificate for a permanent reason revokes it even when a newer delta CRL lists it as
; removeFromCRL, which 5.2.4 allows only for a certificate released from hold (or expired) - a
; CRL issuer's error the letter would turn into acceptance.
;
; OCSP (M3 step 7b: RFC 6960 with RFC 9919's client rules), before the CRLs, when the context holds
; responses (rv_ocsp): every response is read (asn1/ocsp.asm), a successful one without a critical
; extension the library does not understand walked, and each single response of the certificate's
; CertID - its hash SHA-1 or SHA-2's, issuerNameHash that hash of the certificate's issuer field
; (or of the issuer's subject where that is another encoding of the name: OpenSSL and Go hash the
; subject), issuerKeyHash of the issuer key's bits, the certificate's serial - judged:
;   - revoked for good (a reason other than certificateHold, or none): REVOKED once the response is
;     authentic, current or not - the same rule as a CRL's listing, for the same reason;
;   - good, on hold, unknown: current alone (RFC 9919 5: nextUpdate present, thisUpdate <= time <=
;     nextUpdate; else WHY_STALE or WHY_NOT_YET_VALID), and the newest thisUpdate of the authentic
;     ones has the word - of a tie, a hold before good before unknown. Good determines UNREVOKED,
;     but the CRLs are still searched for a listing (.listing: an authentic permanent revocation
;     in a CRL outweighs a responder's good, which may be older); a hold is REVOKED
;     (certificateHold); unknown leaves the CRLs to decide (WHY_UNKNOWN if they do not).
;   Authentic (6960 4.2.2.2, rv_ocsp_authentic, once a response): signed by the issuer's own key -
;   the responderID naming it (byKey: SHA-1 of its key's bits; byName: the certificate's issuer
;   field by RFC 5280 7.1) - or by a delegated responder among the response's certificates
;   (rv_responder: issued by the issuer's very key, id-kp-OCSPSigning, current, and not revoked:
;   id-pkix-ocsp-nocheck, or the store's CRLs in a nested check). The answer never depends on the
;   order the responses come in: every authentic permanent revocation counts, and the newest
;   authentic current one is the newest whichever was read first (a single response its best so
;   far outranks is not even verified).
;
; CRLs, OCSP responses and certificates are public: nothing here is constant time. Every function
; keeps rbx as the context (ha_rv) and rbp as its frame's base, six pushes and a frame of 8 mod 16
; where it calls - rv_ocsp's helpers keep rbp as rv_ocsp's frame, which they read.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "asn1/revocation.inc"

extern httpasm_crl_store_next               ; asn1/crlstore.asm
extern ha_crl_store_seek
extern ha_crl_find
extern httpasm_distribution_point_read      ; asn1/x509ext.asm
extern httpasm_general_name_read
extern httpasm_name_canonical               ; asn1/x500.asm
extern httpasm_name_equal
extern httpasm_signature_verify             ; asn1/certsig.asm
extern ha_signature_verify_given            ; (over the digest the store made: 7a's lever)
extern httpasm_public_key_read              ; asn1/x509.asm
extern ha_xxh64                             ; compress/xxh64.asm
extern httpasm_asn1_read                    ; asn1/asn1.asm (7b: a response's certificates)
extern httpasm_certificate_read             ; asn1/x509.asm
extern httpasm_certificate_verify           ; asn1/certsig.asm
extern httpasm_certificate_extensions       ; asn1/x509ext.asm
extern httpasm_ocsp_response_read           ; asn1/ocsp.asm
extern httpasm_ocsp_cursor_init
extern httpasm_ocsp_next
extern ha_ocsp_digest
extern ha_key_bits

RV_CANON_MAX    equ 8192                    ; a canonical form, or a name completed, at most
RV_ALL_REASONS  equ 0x1FE                   ; ReasonFlags keyCompromise (1) ... aACompromise (8)
RV_CRL_SIGN     equ 1 << 6                  ; keyUsage's cRLSign (bit 6: RFC 5280 4.2.1.3)
RV_SIGNING      equ 3                       ; keyUsage's digitalSignature (bit 0), nonRepudiation
                                            ; (bit 1): 5280 4.2.1.12's bits for OCSP signing
RV_HOLD         equ 6                       ; CRLReason certificateHold
RV_REMOVE       equ 8                       ; CRLReason removeFromCRL
; (7b) the ranks of current single responses of one thisUpdate (rv_ocsp: the higher wins a tie)
OC_RANK_UNKNOWN equ 1                       ; the responder knows nothing of it
OC_RANK_GOOD    equ 2
OC_RANK_HOLD    equ 3                       ; revoked, certificateHold: a revocation first

section .rodata
; (7b) the octets of a digest by its HTTPASM_HASH_* code (0 and SHA-224's 2: none the matcher meets)
rv_digest_octets:   dd 0, 20, 28, 32, 48, 64
CI_ISSUER_LEN   equ 24                      ; asn1/crlstore.asm's index entry: (dword) certificate
CI_REASON       equ 28                      ; issuer named, (dword) the CRLReason

; RV_PUSH / RV_POP: the six callee-saved registers.
%macro RV_PUSH 0
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
%endmacro
%macro RV_POP 0
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
%endmacro

; RV_WHY value: ha_rv.why raised to value (the most specific reason a CRL was passed over).
; Clobbers eax and the flags.
%macro RV_WHY 1
    mov     eax, %1
    cmp     eax, [rbx + ha_rv.why]
    jbe     %%kept
    mov     [rbx + ha_rv.why], eax
%%kept:
%endmacro

section .text

; -----------------------------------------------------------------------------
; void ha_revocation_check(ha_rv *context)
;   The revocation status of the certificate the context names (this file's header): its OCSP
;   responses first (7b), then RFC 5280 6.3 over the store's CRLs. .status and .reason answer -
;   HA_RV_UNREVOKED (current CRLs cover every reason; or a current, authorized OCSP response says
;   good and no authentic CRL lists it; or the certificate is exempt), HA_RV_REVOKED (.reason its
;   CRLReason), HA_RV_UNDETERMINED (.reason a WHY_*). No response of its CertID and a store of no
;   CRL for it is UNDETERMINED (WHY_NONE). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_revocation_check:function hidden (ha_revocation_check.end - ha_revocation_check)
align 16
ha_revocation_check:
    RV_PUSH
    sub     rsp, 8                          ; (six pushes and 8: rsp 16-aligned at the calls)
    mov     rbx, rdi
    xor     eax, eax
    mov     [rbx + ha_rv.status], eax       ; UNREVOKED until a CRL says otherwise
    mov     [rbx + ha_rv.reason], eax
    mov     [rbx + ha_rv.mask], eax
    mov     [rbx + ha_rv.why], eax          ; WHY_NONE
    mov     [rbx + ha_rv.hashed], eax
    mov     [rbx + ha_rv.listing], eax      ; (7b) the CRLs' whole processing, until OCSP says good
    mov     [rbx + ha_rv.ocsp_word], eax    ; (7c) no response's word taken yet
    ; RFC 9608 4: noRevAvail (no revocation information is ever published for it) or ocsp-nocheck
    ; (an OCSP responder's own certificate): step (a)(3) is skipped - (7c) .ocsp_word all ones:
    ; not judged, which path.asm reports as -2 (a stapled response is then nobody's question)
    mov     rax, [rbx + ha_rv.ext]
    test    dword [rax + httpasm_x509_extensions.present], HTTPASM_EXT_NO_REV_AVAIL | HTTPASM_EXT_OCSP_NO_CHECK
    jz      .judged
    mov     dword [rbx + ha_rv.ocsp_word], -1
    jmp     .out
.judged:
    ; ---- (7b) the OCSP responses first (RFC 9919 4.1: a client asks the responder before the CRL)
    cmp     qword [rbx + ha_rv.ocsp_count], 0
    je      .crls
    call    rv_ocsp
    cmp     eax, 1
    je      .out                            ; revoked by an authorized response
    cmp     eax, 2
    jne     .crls                           ; nothing determined: the CRLs as without OCSP
    mov     dword [rbx + ha_rv.listing], 1  ; good: only an authentic CRL's listing may still revoke
.crls:
    mov     rax, [rbx + ha_rv.store]
    or      rax, [rbx + ha_rv.more_store]
    jz      .unlisted                       ; no CRL at all: neither store
    mov     rax, [rbx + ha_rv.ext]
    ; ---- each of its CRL distribution points
    test    dword [rax + httpasm_x509_extensions.present], HTTPASM_EXT_CRL_DISTRIBUTION_POINTS
    jz      .implicit
    mov     r12, [rax + httpasm_x509_extensions.crl_distribution_points]
    mov     r13, [rax + httpasm_x509_extensions.crl_distribution_points_length]
    add     r13, r12                        ; their end
.point:
    cmp     r12, r13
    jae     .implicit
    lea     rdi, [rbx + ha_rv.point]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    call    httpasm_distribution_point_read
    test    rax, rax
    js      .implicit                       ; (never: the certificate's extension read whole)
    add     r12, rax
    mov     dword [rbx + ha_rv.implicit], 0
    call    rv_point
    test    eax, eax
    jnz     .out                            ; determined: REVOKED, or every reason covered
    jmp     .point
.implicit:
    ; ---- 6.3.3's last step: the CRLs its issuer published "not specified in a distribution
    ; point", as a point of no reasons and no cRLIssuer named by the issuer (and issuerAltName)
    lea     rdi, [rbx + ha_rv.point]
    xor     eax, eax
    mov     ecx, httpasm_distribution_point_size / 8
    rep     stosq                           ; HTTPASM_DP_NONE, no cRLIssuer
    mov     dword [rbx + ha_rv.point + httpasm_distribution_point.reasons], 0x1FF
    mov     dword [rbx + ha_rv.implicit], 1
    call    rv_point
    test    eax, eax
    jnz     .out
.unlisted:
    cmp     dword [rbx + ha_rv.listing], 0
    jne     .out                            ; (7b) good, and no authentic CRL lists it: UNREVOKED
.undetermined:
    mov     dword [rbx + ha_rv.status], HA_RV_UNDETERMINED
    mov     eax, [rbx + ha_rv.why]
    cmp     dword [rbx + ha_rv.mask], 0
    je      .why
    mov     ecx, HTTPASM_REVOCATION_WHY_SCOPE
    cmp     eax, ecx
    cmovb   eax, ecx                        ; reasons covered, but not all: the scope at least
.why:
    mov     [rbx + ha_rv.reason], eax
.out:
    ; (7c) a good overruled: an OCSP response said good (.listing) and an authentic CRL's listing
    ; revoked it all the same - the CRL's word stands, not the response's. (A revocation the
    ; responses made returns before .listing is set; the exemptions leave both at 0.)
    cmp     dword [rbx + ha_rv.listing], 0
    je      .answered
    cmp     dword [rbx + ha_rv.status], HA_RV_REVOKED
    jne     .answered
    mov     dword [rbx + ha_rv.ocsp_word], 0
.answered:
    add     rsp, 8
    RV_POP
    ret
.end:

; -----------------------------------------------------------------------------
; rv_point: rbx = the context, .point (and .implicit) the distribution point -> eax 1 when its
;   CRLs determined the status (.status REVOKED, or every reason covered), else 0. The point's
;   CRL issuer: the certificate's issuer, or (cRLIssuer) each directoryName it names that is a CA
;   of the path above the certificate or the anchor (rv_locate; another is WHY_ISSUER). Frame: a
;   GeneralName. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PT_NAME     equ 0                           ; httpasm_general_name (40)
PT_FRAME    equ 40                          ; (8 mod 16)

align 16
rv_point:
    RV_PUSH
    sub     rsp, PT_FRAME
    mov     rbp, rsp
    cmp     qword [rbx + ha_rv.point + httpasm_distribution_point.crl_issuer], 0
    jne     .indirect
    ; ---- the certificate's issuer: its key the working key, its certificate the one above
    mov     rax, [rbx + ha_rv.key]
    mov     [rbx + ha_rv.cur_key], rax
    mov     rax, [rbx + ha_rv.issuer_cert]
    mov     [rbx + ha_rv.cur_icert], rax
    mov     rax, [rbx + ha_rv.issuer_ext]
    mov     [rbx + ha_rv.cur_iext], rax
    mov     rax, [rbx + ha_rv.cert]
    mov     rcx, [rax + httpasm_certificate.issuer]
    mov     [rbx + ha_rv.cur_name], rcx
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    mov     [rbx + ha_rv.cur_name_len], rcx
    mov     dword [rbx + ha_rv.cur_relation], 1
    mov     dword [rbx + ha_rv.cur_indirect], 0
    ; its hash, made once a certificate (the first point that needs it)
    cmp     dword [rbx + ha_rv.hashed], 0
    jne     .hashed
    mov     rax, [rbx + ha_rv.cert]
    mov     rdi, [rbx + ha_rv.canon_a]
    mov     esi, RV_CANON_MAX
    mov     rdx, [rax + httpasm_certificate.issuer]
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    call    httpasm_name_canonical
    mov     dword [rbx + ha_rv.hashed], 2   ; 2: no form (no CRL of the store can match)
    test    rax, rax
    js      .hashed
    mov     rdi, [rbx + ha_rv.canon_a]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     [rbx + ha_rv.hash], rax
    mov     dword [rbx + ha_rv.hashed], 1
.hashed:
    cmp     dword [rbx + ha_rv.hashed], 1
    jne     .none
    mov     r8, [rbx + ha_rv.hash]
    call    rv_crls
    jmp     .out
.indirect:
    ; ---- each directoryName of cRLIssuer: an indirect CRL's issuer, when the path has its key
    mov     dword [rbx + ha_rv.cur_indirect], 1
    mov     r12, [rbx + ha_rv.point + httpasm_distribution_point.crl_issuer]
    mov     r13, [rbx + ha_rv.point + httpasm_distribution_point.crl_issuer_length]
    add     r13, r12
.issuer:
    cmp     r12, r13
    jae     .none
    lea     rdi, [rbp + PT_NAME]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    xor     ecx, ecx
    call    httpasm_general_name_read
    test    rax, rax
    js      .none                           ; (never: the extension read whole)
    add     r12, rax
    cmp     dword [rbp + PT_NAME + httpasm_general_name.kind], HTTPASM_GN_DIRECTORY
    jne     .issuer                         ; (a CRL's issuer is a Name: other forms name none)
    mov     r14, [rbp + PT_NAME + httpasm_general_name.value]
    mov     r15, [rbp + PT_NAME + httpasm_general_name.value_length]
    mov     rdi, r14
    mov     rsi, r15
    call    rv_locate
    test    eax, eax
    jnz     .located
    RV_WHY  HTTPASM_REVOCATION_WHY_ISSUER   ; a signer whose path the library cannot validate
    jmp     .issuer
.located:
    mov     [rbx + ha_rv.cur_name], r14
    mov     [rbx + ha_rv.cur_name_len], r15
    ; an entry naming no certificate issuer is the CRL issuer's: the certificate's when the
    ; point's CRL issuer is its own issuer
    mov     rax, [rbx + ha_rv.cert]
    mov     rdi, r14
    mov     rsi, r15
    mov     rdx, [rax + httpasm_certificate.issuer]
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    call    httpasm_name_equal
    xor     ecx, ecx
    cmp     eax, 1
    sete    cl
    mov     [rbx + ha_rv.cur_relation], ecx
    ; its CRLs, by its canonical form's hash
    mov     rdi, [rbx + ha_rv.canon_a]
    mov     esi, RV_CANON_MAX
    mov     rdx, r14
    mov     rcx, r15
    call    httpasm_name_canonical
    test    rax, rax
    js      .issuer                         ; no form: no CRL of the store is of that name
    mov     rdi, [rbx + ha_rv.canon_a]
    mov     rsi, rax
    xor     edx, edx
    call    ha_xxh64
    mov     r8, rax
    call    rv_crls
    test    eax, eax
    jz      .issuer
    jmp     .out                            ; (eax 1)
.none:
    xor     eax, eax
.out:
    add     rsp, PT_FRAME
    RV_POP
    ret

; -----------------------------------------------------------------------------
; The two stores (7d): httpasm_revocation's crls and more_crls (the online verification's cache, or an
; application's second source) are searched as one store whose more_crls CRLs were added after its
; crls ones. rv_seek and rv_next walk an issuer's CRLs in both in that store's order: one store's
; bucket walk goes from the CRL added last to the first, so more_crls's come first, then crls's (a
; query's reserved word names the store it is in: 1 more_crls, 0 crls) - the listing's first met,
; whose CRLReason answers when two listings of a certificate disagree, is the one store's. rv_rank
; orders records the way "added after" orders them in one store - within a store records grow down
; from its top, so of two the lower was added later; every record of more_crls counts as added after
; every record of crls - for the rounds' "of a tie the one added last" (rv_crls, rv_delta).
; -----------------------------------------------------------------------------

; -----------------------------------------------------------------------------
; rv_seek (7d): rbx = the context, rsi = a query, rdx = the Name sought, rcx = its octets, r8 = its
;   canonical form's hash -> the query set to search the first store of the walk there is
;   (ha_rv.more_store, else ha_rv.store), its reserved word naming it (1, 0); with neither, a search
;   that finds nothing (a guard: the walks run only after .crls found a store). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_seek:
    mov     rdi, [rbx + ha_rv.more_store]
    test    rdi, rdi
    jz      .crls
    push    rsi                             ; (the query, kept across the seek)
    call    ha_crl_store_seek
    pop     rsi
    mov     dword [rsi + httpasm_crl_query.reserved], 1
    ret
.crls:
    mov     rdi, [rbx + ha_rv.store]
    test    rdi, rdi
    jnz     ha_crl_store_seek               ; (a tail call: the seek's reserved 0 names crls)
    ; no store: the query as the seek leaves it, with nothing to find (next 0)
    mov     [rsi + httpasm_crl_query.name], rdx
    mov     [rsi + httpasm_crl_query.name_length], rcx
    mov     [rsi + httpasm_crl_query.hash], r8
    mov     qword [rsi + httpasm_crl_query.next], 0     ; (next and reserved)
    ret

; -----------------------------------------------------------------------------
; rv_next (7d): rbx = the context, rsi = a query rv_seek set -> rax = its next CRL record in the
;   store its reserved word names (httpasm_crl_store_next) and, past more_crls's last, the same
;   Name's CRLs in crls (sought again with the query's own name, length and hash), or 0 when neither
;   store holds more. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_next:
    push    r12                             ; (one push: rsp 16-aligned at the calls)
    mov     r12, rsi
.walk:
    mov     rdi, [rbx + ha_rv.store]
    cmp     dword [r12 + httpasm_crl_query.reserved], 0
    je      .store
    mov     rdi, [rbx + ha_rv.more_store]
.store:
    xor     eax, eax
    test    rdi, rdi
    jz      .out                            ; (rv_seek found no store: next 0, nothing to walk)
    mov     rsi, r12
    call    httpasm_crl_store_next
    test    rax, rax
    jnz     .out
    cmp     dword [r12 + httpasm_crl_query.reserved], 0
    je      .out                            ; crls's last: no more
    mov     rdi, [rbx + ha_rv.store]
    test    rdi, rdi
    jz      .out                            ; more_crls's last, and no crls
    mov     rsi, r12
    mov     rdx, [r12 + httpasm_crl_query.name]
    mov     rcx, [r12 + httpasm_crl_query.name_length]
    mov     r8, [r12 + httpasm_crl_query.hash]
    call    ha_crl_store_seek               ; (its reserved 0 names crls)
    jmp     .walk
.out:
    pop     r12
    ret

; -----------------------------------------------------------------------------
; rv_rank (7d): rbx = the context, rdi = a CRL record of ha_rv.store or ha_rv.more_store -> rax = its
;   rank: of two records, the one added later has the higher rank (this section's header: within a
;   store the lower address, more_crls's above crls's). The address's complement, halved, keeps the
;   order within a store in 63 bits; bit 63 marks more_crls's room. Keeps rdi; clobbers rcx and rdx.
; -----------------------------------------------------------------------------
align 16
rv_rank:
    mov     rax, rdi
    not     rax
    shr     rax, 1                          ; a lower address, a higher rank (bit 63 clear)
    mov     rcx, [rbx + ha_rv.more_store]
    test    rcx, rcx
    jz      .out
    mov     rdx, [rcx + httpasm_crl_store.room]
    cmp     rdi, rdx
    jb      .out
    add     rdx, [rcx + httpasm_crl_store.capacity]
    cmp     rdi, rdx
    jae     .out
    bts     rax, 63                         ; more_crls's: after every one of crls
.out:
    ret

; -----------------------------------------------------------------------------
; rv_crls: rbx = the context (.cur_* the CRL issuer: its Name, key, certificate), r8 = the hash of
;   the Name's canonical form -> eax 1 when its complete CRLs determined the status, else 0. Two
;   walks of the store's CRLs of that issuer (ha_crl_store_seek, .query), so that the answer never
;   depends on the order the CRLs were added in:
;   - the listing: every complete CRL, current or not, searched for the certificate (rv_crl's pass
;     0) - a listing for a permanent reason on any authentic one revokes. An application that adds
;     an older CRL after a newer one (a cache refilled, or a CRL an attacker replays while it is
;     still current) cannot hide the newer one's revocation behind it;
;   - the coverage: the current complete CRLs, newest first - the latest thisUpdate, of a tie the
;     one added last (OpenSSL's get_crl_sk chooses the newest so) - one at a time (rv_crl's pass 1:
;     its signature, its newest delta, a hold) until every reason is covered. A round walks the
;     issuer's CRLs for the newest one older than the last tried (the bound: rv_delta's rule), so a
;     hold the newest CRL puts or releases is its word, never an older one's, and a forged or
;     out-of-scope newest CRL gives way to the next. Not walked once a current, authorized OCSP
;     response said good (7b, .listing): the status is determined, a listing alone can change it.
;   A round is a walk of the issuer's CRLs: with k current ones, k + 2 walks at most (the listing's,
;   one a CRL tried, and a last that finds none untried), and two in the common case, where the
;   newest decides. Frame: none - r12 the hash, r13 the round's newest candidate, r14 and r15 the
;   bound (thisUpdate, record).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_crls:
    RV_PUSH
    sub     rsp, 8                          ; (six pushes and 8: rsp 16-aligned at the calls)
    mov     r12, r8                         ; the hash: each walk seeks it again
    ; ---- the listing: every complete CRL of the issuer, current or not, in both stores
    lea     rsi, [rbx + ha_rv.query]
    mov     rdx, [rbx + ha_rv.cur_name]
    mov     rcx, [rbx + ha_rv.cur_name_len]
    mov     r8, r12
    call    rv_seek
.listed:
    lea     rsi, [rbx + ha_rv.query]
    call    rv_next
    test    rax, rax
    jz      .rounds
    test    dword [rax + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_DELTA
    jnz     .listed                         ; a delta CRL updates a complete one, never alone
    mov     rdi, rax
    xor     esi, esi                        ; pass 0: the listing
    call    rv_crl
    test    eax, eax
    jz      .listed
    jmp     .out                            ; (eax 1: REVOKED)
.rounds:
    cmp     dword [rbx + ha_rv.listing], 0
    jne     .none                           ; (7b) after an OCSP response's good: the listing alone
    ; ---- the coverage: the current complete CRLs, newest first
    mov     r14, 0x7FFFFFFFFFFFFFFF          ; the bound's thisUpdate: later than any (a year 9999 at most)
    mov     r15, -1                         ; its rank (rv_rank's): above every record's
.round:
    xor     r13d, r13d                      ; the newest candidate so far (0: none); rbp its rank
    lea     rsi, [rbx + ha_rv.query]
    mov     rdx, [rbx + ha_rv.cur_name]
    mov     rcx, [rbx + ha_rv.cur_name_len]
    mov     r8, r12
    call    rv_seek
.candidate:
    lea     rsi, [rbx + ha_rv.query]
    call    rv_next
    test    rax, rax
    jz      .chosen
    test    dword [rax + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_DELTA
    jnz     .candidate
    ; current - thisUpdate <= time <= nextUpdate (6.3.3 (a)'s current CRL) - or no candidate (the
    ; listing kept the others' freshness reasons)
    mov     rcx, [rbx + ha_rv.time]
    mov     rdx, [rax + httpasm_crl_record.crl + httpasm_crl.this_update]
    cmp     rcx, rdx
    jl      .candidate
    cmp     rcx, [rax + httpasm_crl_record.crl + httpasm_crl.next_update]
    jg      .candidate
    ; older than the last one tried: an earlier thisUpdate, or the same and added before it (its
    ; rank lower: rv_rank orders the two stores as one)
    mov     rdi, rax
    call    rv_rank                         ; rax: its rank (rdi kept: the record)
    mov     rdx, [rdi + httpasm_crl_record.crl + httpasm_crl.this_update]
    cmp     rdx, r14
    jg      .candidate
    jl      .newer
    cmp     rax, r15
    jae     .candidate
.newer:
    ; newer than the best so far: a later thisUpdate, or the same and added after it (a higher
    ; rank) - of a tie the one added last, as a refreshed CRL is
    test    r13, r13
    jz      .best
    cmp     rdx, [r13 + httpasm_crl_record.crl + httpasm_crl.this_update]
    jl      .candidate
    jg      .best
    cmp     rax, rbp
    jbe     .candidate
.best:
    mov     r13, rdi
    mov     rbp, rax
    jmp     .candidate
.chosen:
    test    r13, r13
    jz      .none                           ; every current CRL tried
    mov     rdi, r13
    mov     esi, 1                          ; pass 1: the coverage
    call    rv_crl
    test    eax, eax
    jnz     .out                            ; (eax 1)
    mov     r14, [r13 + httpasm_crl_record.crl + httpasm_crl.this_update]
    mov     r15, rbp                        ; the bound: the one tried's rank
    jmp     .round                          ; the next newest
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_crl: rbx = the context, rdi = a complete CRL's record of the point's CRL issuer, esi = the pass
;   (rv_crls': 0 the listing, 1 the coverage) -> eax 1 when it determined the status (.status
;   REVOKED and .reason, or the mask complete), else 0 (passed over: .why raised when a reason
;   other than "covered already" kept it out). In both passes, a CRL that 6.3.3 (b) puts out of
;   the point's scope, that breaks the profile under HTTPASM_PATH_STRICT, or whose issuer's
;   certificate is not certified for CRLs ((f), RFC 10007) is not consulted at all.
;   - Pass 0, any CRL: listed for a reason other than certificateHold or removeFromCRL, the
;     certificate is REVOKED once the signature verifies, current CRL or not (revocation is
;     permanent: a CRL issuer conforming to the profile lists a revoked certificate until it
;     expires, so a stale listing is what a current CRL would say, and an attacker who withholds
;     newer CRLs cannot take it back). Otherwise a CRL that would cover something new but is not
;     current keeps its freshness reason (WHY_NOT_YET_VALID, WHY_STALE) - it cannot say UNREVOKED,
;     and its signature is not verified (the costliest step, spared).
;   - Pass 1, a current CRL (rv_crls' newest untried): (e) something not covered yet, (g) its
;     signature, (c), (h), (i) its newest current delta first, (j) its hold, (k) a release, (l)
;     its reasons into the mask.
;   rbp holds the pass (no frame here). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_crl:
    RV_PUSH
    sub     rsp, 8                          ; (six pushes and 8: rsp 16-aligned at the calls)
    mov     r12, rdi                        ; the record
    mov     ebp, esi                        ; the pass
    mov     r15, [rbx + ha_rv.cert]
    ; ---- (b)(1): a point's cRLIssuer is served by indirect CRLs only
    mov     r14d, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_flags]
    cmp     dword [rbx + ha_rv.cur_indirect], 0
    je      .scope_idp
    test    r14d, HTTPASM_IDP_INDIRECT
    jz      .scope
.scope_idp:
    ; ---- (b)(2): the issuing distribution point's scope
    test    dword [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.present], HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT
    jz      .reasons
    cmp     dword [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_name_kind], HTTPASM_DP_NONE
    je      .only
    mov     rdi, r12
    call    rv_idp_meets                    ; (i): one of its names one of the point's
    test    eax, eax
    jz      .scope
.only:
    mov     rax, [rbx + ha_rv.ext]
    mov     ecx, [rax + httpasm_x509_extensions.ca]     ; (1 only with basicConstraints' cA)
    test    r14d, HTTPASM_IDP_USER_CERTS
    jz      .ca_only
    test    ecx, ecx
    jnz     .scope                          ; (ii) end entities only: not a CA
.ca_only:
    test    r14d, HTTPASM_IDP_CA_CERTS
    jz      .reasons
    test    ecx, ecx
    jz      .scope                          ; (iii) CAs only: not an end entity
.reasons:
    ; ---- (d): interim_reasons_mask - the IDP's onlySomeReasons (0x1FF without) and the point's
    ; reasons (0x1FF without) in common, of the eight reasons
    mov     r13d, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_reasons]
    and     r13d, [rbx + ha_rv.point + httpasm_distribution_point.reasons]
    and     r13d, RV_ALL_REASONS
    ; ---- HTTPASM_PATH_STRICT: a CRL that breaks the profile is not consulted
    test    dword [rbx + ha_rv.path_flags], HTTPASM_PATH_STRICT
    jz      .authority
    test    dword [r12 + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_PROFILE
    jz      .authority
    mov     eax, HTTPASM_REVOCATION_WHY_PROFILE
    jmp     .refused
.authority:
    ; ---- (f), RFC 10007: a v3 issuer certificate certifies its key for CRLs only with keyUsage's
    ; cRLSign (v1, v2 certificates have no extensions to say it; an anchor taken as given: 0)
    mov     rax, [rbx + ha_rv.cur_icert]
    test    rax, rax
    jz      .listing
    cmp     dword [rax + httpasm_certificate.version], 3
    jne     .listing
    mov     rax, [rbx + ha_rv.cur_iext]
    test    dword [rax + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .no_crl_sign
    test    dword [rax + httpasm_x509_extensions.key_usage], RV_CRL_SIGN
    jnz     .listing
.no_crl_sign:
    mov     eax, HTTPASM_REVOCATION_WHY_KEY_USAGE
.refused:
    ; not consulted (eax: why): the reason kept only when it would have covered something new - one
    ; whose reasons are covered already adds nothing (6.3.3 (e)), its refusal neither
    mov     ecx, [rbx + ha_rv.mask]
    not     ecx
    test    ecx, r13d
    jz      .passed
    cmp     eax, [rbx + ha_rv.why]
    jbe     .passed
    mov     [rbx + ha_rv.why], eax
    jmp     .passed
.listing:
    test    ebp, ebp
    jz      .search
    ; ---- pass 1, (e): something not covered yet, or the CRL adds nothing
    mov     eax, [rbx + ha_rv.mask]
    not     eax
    test    eax, r13d
    jz      .passed                         ; nothing new: covered already (6.3.3 (e))
.search:
    ; ---- the certificate on this CRL: a binary search (its certificate issuer by relation)
    mov     rdi, r12
    mov     rsi, [r15 + httpasm_certificate.serial]
    mov     rdx, [r15 + httpasm_certificate.serial_length]
    mov     rcx, [r15 + httpasm_certificate.issuer]
    mov     r8, [r15 + httpasm_certificate.issuer_length]
    mov     r9d, [rbx + ha_rv.cur_relation]
    call    ha_crl_find
    mov     r14, rax                        ; its entry, or 0
    test    ebp, ebp
    jnz     .current
    ; ---- pass 0: listed for good - revoked when the CRL is authentic, current or not
    test    rax, rax
    jz      .unlisted
    mov     eax, [r14 + CI_REASON]
    cmp     eax, RV_HOLD
    je      .unlisted
    cmp     eax, RV_REMOVE
    je      .unlisted
    mov     rdi, r12
    call    rv_verify
    test    eax, eax
    jnz     .passed                         ; (.why raised: not the issuer's CRL)
    mov     eax, [r14 + CI_REASON]
    jmp     .revoked
.unlisted:
    ; not listed for good: one that would cover something new but is not current keeps its
    ; freshness reason, unverified (a current one is the coverage's)
    mov     eax, [rbx + ha_rv.mask]
    not     eax
    test    eax, r13d
    jz      .passed                         ; nothing new: no reason of its own to keep
    mov     rax, [rbx + ha_rv.time]
    cmp     rax, [r12 + httpasm_crl_record.crl + httpasm_crl.this_update]
    jge     .not_early
    RV_WHY  HTTPASM_REVOCATION_WHY_NOT_YET_VALID
    jmp     .passed
.not_early:
    cmp     rax, [r12 + httpasm_crl_record.crl + httpasm_crl.next_update]
    jle     .passed                         ; current: the coverage tries it
    RV_WHY  HTTPASM_REVOCATION_WHY_STALE
    jmp     .passed
.current:
    ; ---- pass 1, (g): its signature by the issuer's key
    mov     rdi, r12
    call    rv_verify
    test    eax, eax
    jnz     .passed
    ; ---- (c), (h), (i): the newest current delta CRL of its scope, searched first
    mov     rdi, r12
    call    rv_delta
    test    rax, rax
    jz      .complete
    mov     eax, [rax + CI_REASON]
    cmp     eax, RV_REMOVE
    je      .covered                        ; (k): released from hold - UNREVOKED
    jmp     .revoked                        ; revoked since the base, or on hold now
.complete:
    ; ---- (j): the complete CRL's listing - a permanent one revoked in pass 0 (or its CRL failed
    ; the signature there and here), so certificateHold or removeFromCRL alone reach here
    test    r14, r14
    jz      .covered
    mov     eax, [r14 + CI_REASON]
    cmp     eax, RV_HOLD
    je      .revoked                        ; on hold while listed
.covered:
    ; ---- (l): its reasons covered; all of them: UNREVOKED, determined
    or      [rbx + ha_rv.mask], r13d
    cmp     dword [rbx + ha_rv.mask], RV_ALL_REASONS
    jne     .passed
    mov     eax, 1
    jmp     .out
.revoked:
    mov     dword [rbx + ha_rv.status], HA_RV_REVOKED
    mov     [rbx + ha_rv.reason], eax
    mov     eax, 1
    jmp     .out
.scope:
    RV_WHY  HTTPASM_REVOCATION_WHY_SCOPE
.passed:
    xor     eax, eax
.out:
    add     rsp, 8
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_verify: rbx = the context, rdi = a record -> eax 0 when the CRL issuer's key (.cur_key) made
;   its signature over its TBSCertList under its signatureAlgorithm, else -1 with .why raised
;   (WHY_ALGORITHM for an algorithm the library does not verify, else WHY_SIGNATURE). Over the
;   digest the store made when it added the CRL (ha_signature_verify_given: the list is not hashed
;   again - 290 us for one of 10,000 entries), or, without one (pure EdDSA signs the list itself),
;   over the list (httpasm_signature_verify). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_verify:
    sub     rsp, 24                         ; (rsp 16-aligned at the call; [rsp], [rsp + 8] the 7th and 8th arguments)
    mov     rax, rdi
    mov     rcx, [rax + httpasm_crl_record.crl + httpasm_crl.signature_length]
    mov     [rsp], rcx                      ; signature_length: the stack's argument
    lea     rcx, [rax + httpasm_crl_record.digest_hash]
    mov     [rsp + 8], rcx                  ; the digest block (ha_signature_verify_given's alone)
    mov     rdi, [rbx + ha_rv.cur_key]
    mov     rsi, [rax + httpasm_crl_record.crl + httpasm_crl.signature_algorithm]
    mov     rdx, [rax + httpasm_crl_record.crl + httpasm_crl.signature_algorithm_length]
    mov     rcx, [rax + httpasm_crl_record.crl + httpasm_crl.tbs]
    mov     r8, [rax + httpasm_crl_record.crl + httpasm_crl.tbs_length]
    mov     r9, [rax + httpasm_crl_record.crl + httpasm_crl.signature]
    cmp     dword [rax + httpasm_crl_record.digest_hash], 0
    je      .whole
    call    ha_signature_verify_given
    jmp     .verified
.whole:
    call    httpasm_signature_verify
.verified:
    add     rsp, 24
    test    eax, eax
    jz      .out
    mov     ecx, HTTPASM_REVOCATION_WHY_SIGNATURE
    mov     edx, HTTPASM_REVOCATION_WHY_ALGORITHM
    cmp     eax, -4
    cmove   ecx, edx
    cmp     ecx, [rbx + ha_rv.why]
    jbe     .bad
    mov     [rbx + ha_rv.why], ecx
.bad:
    mov     eax, -1
.out:
    ret

; -----------------------------------------------------------------------------
; rv_delta: rbx = the context, rdi = a current, authentic complete CRL's record -> rax = the index
;   entry listing the certificate on the newest current delta CRL of its scope (6.3.3 (c), (h),
;   (i); 5.2.4's conditions: the same issuer - its bucket walk -, the same issuing distribution
;   point and authority key identifier, the complete CRL's number at least the delta's base and
;   below the delta's own number; the latest thisUpdate, 5.2.4's "most current", and of a tie the
;   one added last; signed by the same key), or 0 when there is no such delta or it does not list
;   the certificate. A newest delta whose signature the key did not make is passed over for the
;   next newest (a forged delta must not stop the complete CRL's answer, nor hide a genuine
;   delta's). Frame: the bound the candidates must be older than - (thisUpdate, record), the
;   ones tried.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
DL_BOUND_TIME   equ 0
DL_BOUND_REC    equ 8                       ; (7d) the bound's rank (rv_rank's), not its record
DL_BEST_RANK    equ 16                      ; (7d) the newest candidate's rank
DL_FRAME        equ 24                      ; (8 mod 16)

align 16
rv_delta:
    RV_PUSH
    sub     rsp, DL_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the complete CRL
    cmp     qword [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number], 0
    je      .none                           ; a v1 CRL: no number for a delta's base to meet
    mov     rax, 0x7FFFFFFFFFFFFFFF
    mov     [rbp + DL_BOUND_TIME], rax
    mov     qword [rbp + DL_BOUND_REC], -1  ; (a rank above every record's: at the bound's time, every one is older)
.round:
    xor     r13d, r13d                      ; the newest candidate so far (0: none)
    lea     rsi, [rbx + ha_rv.delta_query]
    mov     rdx, [r12 + httpasm_crl_record.crl + httpasm_crl.issuer]
    mov     rcx, [r12 + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    mov     r8, [r12 + httpasm_crl_record.name_hash]
    call    rv_seek
.candidate:
    lea     rsi, [rbx + ha_rv.delta_query]
    call    rv_next
    test    rax, rax
    jz      .chosen
    mov     r14, rax
    test    dword [r14 + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_DELTA
    jz      .candidate
    test    dword [rbx + ha_rv.path_flags], HTTPASM_PATH_STRICT
    jz      .current
    test    dword [r14 + httpasm_crl_record.flags], HTTPASM_CRL_RECORD_PROFILE
    jnz     .candidate
.current:
    mov     rax, [rbx + ha_rv.time]
    cmp     rax, [r14 + httpasm_crl_record.crl + httpasm_crl.this_update]
    jl      .candidate
    cmp     rax, [r14 + httpasm_crl_record.crl + httpasm_crl.next_update]
    jg      .candidate
    ; older than the last one tried: an earlier thisUpdate, or the same and added before it (its
    ; rank lower: rv_rank orders the two stores as one)
    mov     rdi, r14
    call    rv_rank
    mov     r15, rax                        ; the candidate's rank
    mov     rax, [r14 + httpasm_crl_record.crl + httpasm_crl.this_update]
    cmp     rax, [rbp + DL_BOUND_TIME]
    jg      .candidate
    jl      .newer
    cmp     r15, [rbp + DL_BOUND_REC]
    jae     .candidate
.newer:
    ; newer than the best so far: a later thisUpdate, or the same and added after it (a higher
    ; rank) - of a tie the one added last, as a refreshed CRL is
    test    r13, r13
    jz      .scope
    cmp     rax, [r13 + httpasm_crl_record.crl + httpasm_crl.this_update]
    jl      .candidate
    jg      .scope
    cmp     r15, [rbp + DL_BEST_RANK]
    jbe     .candidate
.scope:
    mov     rdi, r12
    mov     rsi, r14
    call    rv_same_scope
    test    eax, eax
    jz      .candidate
    ; 5.2.4 (c): the complete CRL's number at least the delta's base ...
    mov     rdi, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number]
    mov     rsi, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number_length]
    mov     rdx, [r14 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.base_crl_number]
    mov     rcx, [r14 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.base_crl_number_length]
    call    rv_number_cmp
    test    eax, eax
    js      .candidate
    ; ... (d): and below the delta's own
    mov     rdi, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number]
    mov     rsi, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number_length]
    mov     rdx, [r14 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number]
    mov     rcx, [r14 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.crl_number_length]
    call    rv_number_cmp
    test    eax, eax
    jns     .candidate
    mov     r13, r14
    mov     [rbp + DL_BEST_RANK], r15
    jmp     .candidate
.chosen:
    test    r13, r13
    jz      .none
    mov     rdi, r13
    call    rv_verify                       ; (h): the key of the complete CRL made it
    test    eax, eax
    jz      .verified
    mov     rax, [r13 + httpasm_crl_record.crl + httpasm_crl.this_update]
    mov     [rbp + DL_BOUND_TIME], rax
    mov     rax, [rbp + DL_BEST_RANK]
    mov     [rbp + DL_BOUND_REC], rax       ; the bound: the one tried's rank
    jmp     .round                          ; the next newest
.verified:
    mov     rax, [rbx + ha_rv.cert]
    mov     rdi, r13
    mov     rsi, [rax + httpasm_certificate.serial]
    mov     rdx, [rax + httpasm_certificate.serial_length]
    mov     rcx, [rax + httpasm_certificate.issuer]
    mov     r8, [rax + httpasm_certificate.issuer_length]
    mov     r9d, [rbx + ha_rv.cur_relation]
    call    ha_crl_find
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, DL_FRAME
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_same_scope: rdi = a complete CRL's record, rsi = a delta's -> eax 1 when 5.2.4 (b) and 6.3.3
;   (c)(2), (3) hold: an issuing distribution point in neither, or in both with every field the
;   same (its BOOLEANs, its reasons, its name's form and octets), and the authority key identifiers
;   the same (keyIdentifier, authorityCertIssuer and authorityCertSerialNumber octets; both absent
;   is the same). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_same_scope:
    push    r12
    push    r13
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the calls)
    lea     r12, [rdi + httpasm_crl_record.extensions]
    lea     r13, [rsi + httpasm_crl_record.extensions]
    xor     eax, eax
    mov     ecx, [r12 + httpasm_x509_crl_extensions.present]
    xor     ecx, [r13 + httpasm_x509_crl_extensions.present]
    test    ecx, HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT
    jnz     .out                            ; in one only
    test    dword [r12 + httpasm_x509_crl_extensions.present], HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT
    jz      .aki
    mov     ecx, [r12 + httpasm_x509_crl_extensions.idp_flags]
    cmp     ecx, [r13 + httpasm_x509_crl_extensions.idp_flags]
    jne     .out
    mov     ecx, [r12 + httpasm_x509_crl_extensions.idp_reasons]
    cmp     ecx, [r13 + httpasm_x509_crl_extensions.idp_reasons]
    jne     .out
    mov     ecx, [r12 + httpasm_x509_crl_extensions.idp_name_kind]
    cmp     ecx, [r13 + httpasm_x509_crl_extensions.idp_name_kind]
    jne     .out
    mov     rdi, [r12 + httpasm_x509_crl_extensions.idp_name]
    mov     rsi, [r12 + httpasm_x509_crl_extensions.idp_name_length]
    mov     rdx, [r13 + httpasm_x509_crl_extensions.idp_name]
    mov     rcx, [r13 + httpasm_x509_crl_extensions.idp_name_length]
    call    rv_bytes_equal
    test    eax, eax
    jz      .out
.aki:
    mov     rdi, [r12 + httpasm_x509_crl_extensions.authority_key_id]
    mov     rsi, [r12 + httpasm_x509_crl_extensions.authority_key_id_length]
    mov     rdx, [r13 + httpasm_x509_crl_extensions.authority_key_id]
    mov     rcx, [r13 + httpasm_x509_crl_extensions.authority_key_id_length]
    call    rv_bytes_equal
    test    eax, eax
    jz      .out
    mov     rdi, [r12 + httpasm_x509_crl_extensions.authority_cert_issuer]
    mov     rsi, [r12 + httpasm_x509_crl_extensions.authority_cert_issuer_length]
    mov     rdx, [r13 + httpasm_x509_crl_extensions.authority_cert_issuer]
    mov     rcx, [r13 + httpasm_x509_crl_extensions.authority_cert_issuer_length]
    call    rv_bytes_equal
    test    eax, eax
    jz      .out
    mov     rdi, [r12 + httpasm_x509_crl_extensions.authority_cert_serial]
    mov     rsi, [r12 + httpasm_x509_crl_extensions.authority_cert_serial_length]
    mov     rdx, [r13 + httpasm_x509_crl_extensions.authority_cert_serial]
    mov     rcx, [r13 + httpasm_x509_crl_extensions.authority_cert_serial_length]
    call    rv_bytes_equal
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; rv_bytes_equal: rdi/rsi = octets and their length, rdx/rcx = others -> eax 1 when they are the
;   same octets (two of no octets are), else 0. Clobbers rcx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
rv_bytes_equal:
    xor     eax, eax
    cmp     rsi, rcx
    jne     .out
    test    rcx, rcx
    jz      .yes
    mov     rsi, rdx
    repe    cmpsb
    jne     .out
.yes:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; rv_number_cmp: rdi/rsi = a non-negative INTEGER's contents (a CRL number), rdx/rcx = another's
;   -> eax < 0, 0, > 0 as the first number is below, equal to or above the second: leading zero
;   octets passed over (DER's one before a high bit), then the longer is the larger, then the
;   octets in order. Clobbers rcx, rdx, rsi, rdi and the flags.
; -----------------------------------------------------------------------------
align 16
rv_number_cmp:
.lead_a:
    test    rsi, rsi
    jz      .lead_b
    cmp     byte [rdi], 0
    jne     .lead_b
    inc     rdi
    dec     rsi
    jmp     .lead_a
.lead_b:
    test    rcx, rcx
    jz      .lengths
    cmp     byte [rdx], 0
    jne     .lengths
    inc     rdx
    dec     rcx
    jmp     .lead_b
.lengths:
    cmp     rsi, rcx
    jne     .unsigned
    test    rcx, rcx
    jz      .equal
    mov     rsi, rdx
    repe    cmpsb
    movzx   eax, byte [rdi - 1]
    movzx   ecx, byte [rsi - 1]
    sub     eax, ecx                        ; (0 when every octet agreed)
    ret
.equal:
    xor     eax, eax
    ret
.unsigned:
    sbb     eax, eax                        ; -1 when shorter (CF), else 0 ...
    or      eax, 1                          ; ... -1 or 1
    ret

; -----------------------------------------------------------------------------
; rv_locate: rbx = the context, rdi = a Name's DER (a point's cRLIssuer), rsi = its octets -> eax 1
;   when it is the subject of a CA of the path above the certificate (the nearest: slot k + 1 up)
;   or of the anchor - .cur_key (the working key for slot k + 1, the anchor's prepared key, else
;   the CA's key read into .spare_key), .cur_icert and .cur_iext (its certificate and extensions:
;   RFC 10007's; 0 for an anchor taken as given) set; 0 when it is neither (an indirect CRL's
;   signer the library cannot authenticate: its own path is not the certificate's).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_locate:
    RV_PUSH
    sub     rsp, 8                          ; (six pushes and 8: rsp 16-aligned at the calls)
    mov     r12, rdi                        ; the name
    mov     r13, rsi
    mov     r14, [rbx + ha_rv.index]
    inc     r14                             ; j: the CAs above the certificate
.slot:
    cmp     r14, [rbx + ha_rv.count]
    jae     .anchor
    mov     r15, r14
    shl     r15, 9                          ; (HA_RV_SLOT = 512)
    add     r15, [rbx + ha_rv.slots]
    mov     rdi, [r15 + HA_RV_SLOT_CERT + httpasm_certificate.subject]
    mov     rsi, [r15 + HA_RV_SLOT_CERT + httpasm_certificate.subject_length]
    mov     rdx, r12
    mov     rcx, r13
    call    httpasm_name_equal
    cmp     eax, 1
    je      .in_path
    inc     r14
    jmp     .slot
.in_path:
    mov     rax, [rbx + ha_rv.key]          ; the certificate's own issuer: the working key
    mov     rcx, [rbx + ha_rv.index]
    inc     rcx
    cmp     r14, rcx
    je      .path_key
    mov     rdi, [rbx + ha_rv.spare_key]    ; a CA further up: its key read again
    mov     rsi, [r15 + HA_RV_SLOT_CERT + httpasm_certificate.spki]
    mov     rdx, [r15 + HA_RV_SLOT_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .no                             ; (never: the path read it as a CA's)
    mov     rax, [rbx + ha_rv.spare_key]
.path_key:
    mov     [rbx + ha_rv.cur_key], rax
    lea     rax, [r15 + HA_RV_SLOT_CERT]
    mov     [rbx + ha_rv.cur_icert], rax
    lea     rax, [r15 + HA_RV_SLOT_EXT]
    mov     [rbx + ha_rv.cur_iext], rax
    mov     eax, 1
    jmp     .out
.anchor:
    mov     r15, [rbx + ha_rv.anchor]
    mov     rdi, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.subject]
    mov     rsi, [r15 + httpasm_trust_anchor.certificate + httpasm_certificate.subject_length]
    mov     rdx, r12
    mov     rcx, r13
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .no
    lea     rax, [r15 + httpasm_trust_anchor.key]
    mov     [rbx + ha_rv.cur_key], rax
    xor     eax, eax
    xor     ecx, ecx
    test    dword [rbx + ha_rv.path_flags], HTTPASM_PATH_ANCHOR_AS_GIVEN
    jnz     .anchor_given                   ; its name and key alone: no keyUsage judged
    lea     rax, [r15 + httpasm_trust_anchor.certificate]
    lea     rcx, [r15 + httpasm_trust_anchor.extensions]
.anchor_given:
    mov     [rbx + ha_rv.cur_icert], rax
    mov     [rbx + ha_rv.cur_iext], rcx
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, 8
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_idp_meets: rbx = the context, rdi = a record whose issuing distribution point names its
;   point (fullName or nameRelativeToCRLIssuer) -> eax 1 when one of its names is one of the
;   point's (6.3.3 (b)(2)(i)): the point's distributionPoint names (fullName; a
;   nameRelativeToCRLIssuer completed under the point's CRL issuer, .cur_name), else its cRLIssuer
;   names, else - 6.3.3's last step - the certificate's issuer and its issuerAltName names. The
;   IDP's relative name is completed under the CRL's issuer (in .canon_a), the point's in
;   .canon_b; a completion past 8 KiB meets nothing. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_idp_meets:
    RV_PUSH
    sub     rsp, 8                          ; (six pushes and 8: rsp 16-aligned at the calls)
    mov     r12, rdi
    ; ---- A: the issuing distribution point's names (r13/r14, one Name when ebp is 1)
    mov     r13, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_name]
    mov     r14, [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_name_length]
    xor     ebp, ebp                        ; GeneralNames
    cmp     dword [r12 + httpasm_crl_record.extensions + httpasm_x509_crl_extensions.idp_name_kind], HTTPASM_DP_RELATIVE
    jne     .point
    mov     rdi, [rbx + ha_rv.canon_a]
    mov     rsi, [r12 + httpasm_crl_record.crl + httpasm_crl.issuer]
    mov     rdx, [r12 + httpasm_crl_record.crl + httpasm_crl.issuer_length]
    mov     rcx, r13
    mov     r8, r14
    call    rv_expand
    test    rax, rax
    js      .no
    mov     r13, [rbx + ha_rv.canon_a]
    mov     r14, rax
    mov     ebp, 1                          ; one Name
.point:
    ; ---- B: the point's names
    mov     eax, [rbx + ha_rv.point + httpasm_distribution_point.name_kind]
    cmp     eax, HTTPASM_DP_FULL_NAME
    je      .full
    cmp     eax, HTTPASM_DP_RELATIVE
    je      .relative
    mov     rcx, [rbx + ha_rv.point + httpasm_distribution_point.crl_issuer]
    test    rcx, rcx
    jnz     .crl_issuer
    ; 6.3.3's last step: the certificate's issuer, then its issuerAltName
    mov     r15, [rbx + ha_rv.cert]
    mov     rdi, r13
    mov     rsi, r14
    mov     edx, ebp
    mov     rcx, [r15 + httpasm_certificate.issuer]
    mov     r8, [r15 + httpasm_certificate.issuer_length]
    mov     r9d, 1
    call    rv_meets
    test    eax, eax
    jnz     .out
    mov     rax, [rbx + ha_rv.ext]
    mov     rcx, [rax + httpasm_x509_extensions.issuer_alt_names]
    test    rcx, rcx
    jz      .no
    mov     r8, [rax + httpasm_x509_extensions.issuer_alt_names_length]
    jmp     .names
.full:
    mov     rcx, [rbx + ha_rv.point + httpasm_distribution_point.name]
    mov     r8, [rbx + ha_rv.point + httpasm_distribution_point.name_length]
    jmp     .names
.crl_issuer:
    mov     r8, [rbx + ha_rv.point + httpasm_distribution_point.crl_issuer_length]
.names:
    mov     rdi, r13
    mov     rsi, r14
    mov     edx, ebp
    xor     r9d, r9d                        ; GeneralNames
    call    rv_meets
    jmp     .out
.relative:
    mov     rdi, [rbx + ha_rv.canon_b]
    mov     rsi, [rbx + ha_rv.cur_name]
    mov     rdx, [rbx + ha_rv.cur_name_len]
    mov     rcx, [rbx + ha_rv.point + httpasm_distribution_point.name]
    mov     r8, [rbx + ha_rv.point + httpasm_distribution_point.name_length]
    call    rv_expand
    test    rax, rax
    js      .no
    mov     rdi, r13
    mov     rsi, r14
    mov     edx, ebp
    mov     rcx, [rbx + ha_rv.canon_b]
    mov     r8, rax
    mov     r9d, 1                          ; one Name
    call    rv_meets
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, 8
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_meets: rdi/rsi = names A, edx = 1 when A is one Name's DER (else GeneralNames' contents),
;   rcx/r8 = names B, r9d = the same for B -> eax 1 when a name of A is a name of B (rv_gn_equal),
;   else 0 (names that do not read end their walk: a read extension's always read). Frame: a
;   GeneralName of each side, B's place. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
MT_A        equ 0                           ; httpasm_general_name (40)
MT_B        equ 40                          ; httpasm_general_name (40)
MT_B_START  equ 80
MT_B_END    equ 88
MT_B_ONE    equ 96
MT_FRAME    equ 104                         ; (8 mod 16)

align 16
rv_meets:
    RV_PUSH
    sub     rsp, MT_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; A's next name
    lea     r13, [rdi + rsi]                ; A's end
    mov     r14d, edx
    mov     [rbp + MT_B_START], rcx
    add     r8, rcx
    mov     [rbp + MT_B_END], r8
    mov     [rbp + MT_B_ONE], r9
.a:
    cmp     r12, r13
    jae     .no
    lea     rdi, [rbp + MT_A]
    mov     rsi, r12
    mov     rdx, r13
    sub     rdx, r12
    mov     ecx, r14d
    call    rv_name_at
    test    rax, rax
    js      .no
    add     r12, rax
    mov     r15, [rbp + MT_B_START]
.b:
    cmp     r15, [rbp + MT_B_END]
    jae     .a
    lea     rdi, [rbp + MT_B]
    mov     rsi, r15
    mov     rdx, [rbp + MT_B_END]
    sub     rdx, r15
    mov     ecx, [rbp + MT_B_ONE]
    call    rv_name_at
    test    rax, rax
    js      .a
    add     r15, rax
    lea     rdi, [rbp + MT_A]
    lea     rsi, [rbp + MT_B]
    call    rv_gn_equal
    test    eax, eax
    jz      .b
    jmp     .out                            ; (eax 1)
.no:
    xor     eax, eax
.out:
    add     rsp, MT_FRAME
    RV_POP
    ret

; rv_name_at: rdi = an httpasm_general_name to fill, rsi = names, rdx = their octets left, ecx = 1
; when they are one Name's DER (a directoryName of all of them) -> rax = the octets it took, or -1.
; Clobbers the caller-saved registers.
align 16
rv_name_at:
    test    ecx, ecx
    jz      httpasm_general_name_read       ; (a tail call: its flags argument, ecx, is 0)
    mov     dword [rdi + httpasm_general_name.kind], HTTPASM_GN_DIRECTORY
    mov     [rdi + httpasm_general_name.value], rsi
    mov     [rdi + httpasm_general_name.value_length], rdx
    xor     eax, eax
    mov     [rdi + httpasm_general_name.other_type], rax
    mov     [rdi + httpasm_general_name.other_type_length], rax
    mov     rax, rdx                        ; the whole of them
    ret

; -----------------------------------------------------------------------------
; rv_gn_equal: rdi = a GeneralName, rsi = another -> eax 1 when they name the same thing by RFC
;   5280 7's comparisons, else 0: of one form; directoryNames by 7.1 (httpasm_name_equal);
;   dNSNames without regard to ASCII case (7.2); rfc822Names' local parts exactly and their
;   hosts without regard to case (7.5); URIs' schemes and hosts without regard to case and the
;   rest exactly (7.4: rv_uri_equal); otherNames' type and value octets; the other forms their
;   octets. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_gn_equal:
    sub     rsp, 8                          ; (rsp 16-aligned at the calls)
    xor     eax, eax
    mov     ecx, [rdi + httpasm_general_name.kind]
    cmp     ecx, [rsi + httpasm_general_name.kind]
    jne     .out
    mov     r8, rdi
    mov     r9, rsi
    mov     rdi, [r8 + httpasm_general_name.value]
    mov     rsi, [r8 + httpasm_general_name.value_length]
    mov     rdx, [r9 + httpasm_general_name.value]
    cmp     ecx, HTTPASM_GN_DIRECTORY
    je      .directory
    cmp     ecx, HTTPASM_GN_DNS
    je      .dns
    cmp     ecx, HTTPASM_GN_RFC822
    je      .mail
    cmp     ecx, HTTPASM_GN_URI
    je      .uri
    cmp     ecx, HTTPASM_GN_OTHER
    jne     .octets
    ; otherName: its type's octets first (r8, r9 kept across the call: pushed, an even count)
    push    r8
    push    r9
    push    rdi
    push    rsi
    mov     rdi, [r8 + httpasm_general_name.other_type]
    mov     rsi, [r8 + httpasm_general_name.other_type_length]
    mov     rdx, [r9 + httpasm_general_name.other_type]
    mov     rcx, [r9 + httpasm_general_name.other_type_length]
    call    rv_bytes_equal
    pop     rsi
    pop     rdi
    pop     r9
    pop     r8
    test    eax, eax
    jz      .out
    mov     rdx, [r9 + httpasm_general_name.value]
.octets:
    mov     rcx, [r9 + httpasm_general_name.value_length]
    call    rv_bytes_equal
    jmp     .out
.directory:
    mov     rcx, [r9 + httpasm_general_name.value_length]
    call    httpasm_name_equal
    xor     ecx, ecx
    cmp     eax, 1
    sete    cl
    mov     eax, ecx
    jmp     .out
.dns:
    mov     rcx, [r9 + httpasm_general_name.value_length]
    xor     r8d, r8d                        ; caseless from the first octet
    call    rv_caseless
    jmp     .out
.mail:
    mov     rcx, [r9 + httpasm_general_name.value_length]
    call    rv_mail_equal
    jmp     .out
.uri:
    mov     rcx, [r9 + httpasm_general_name.value_length]
    call    rv_uri_equal
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; rv_caseless: rdi/rsi = octets, rdx/rcx = others, r8 = where ASCII case starts to be ignored
;   (octets before it compared exactly) -> eax 1 when they are equal so, else 0. Clobbers rcx,
;   r9-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
rv_caseless:
    xor     eax, eax
    cmp     rsi, rcx
    jne     .out
    xor     r9d, r9d                        ; the octet's index
.octet:
    cmp     r9, rsi
    jae     .yes
    movzx   r10d, byte [rdi + r9]
    movzx   r11d, byte [rdx + r9]
    cmp     r9, r8
    jb      .compare                        ; before the caseless part: exactly
    lea     ecx, [r10 - 'A']
    cmp     ecx, 'Z' - 'A'
    ja      .a_folded
    or      r10d, 0x20
.a_folded:
    lea     ecx, [r11 - 'A']
    cmp     ecx, 'Z' - 'A'
    ja      .compare
    or      r11d, 0x20
.compare:
    cmp     r10d, r11d
    jne     .out
    inc     r9
    jmp     .octet
.yes:
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; rv_mail_equal: rdi/rsi = an rfc822Name, rdx/rcx = another -> eax 1 when the same mailbox by RFC
;   5280 7.5: the local part (to the last '@', included) exactly, the host without regard to case;
;   a name without '@' (a host or a domain) wholly without regard to case. Equal lengths keep the
;   '@' in one place in both: an '@' elsewhere in the other fails the exact part. Clobbers rcx,
;   r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
rv_mail_equal:
    mov     r8, rsi                         ; the last '@' in the first, + 1 (0: none)
.find:
    test    r8, r8
    jz      rv_caseless                     ; (r8 0: no '@', every octet without regard to case)
    cmp     byte [rdi + r8 - 1], '@'
    je      rv_caseless                     ; (exactly through the '@', the host caseless)
    dec     r8
    jmp     .find

; -----------------------------------------------------------------------------
; rv_uri_equal: rdi/rsi = a URI, rdx/rcx = another -> eax 1 when the same by RFC 5280 7.4: the
;   scheme (to the first ':') and the host without regard to case, everything else exactly. The
;   host is the authority's ("//" after the scheme, to '/', '?', '#' or the end) after its last
;   '@', to a port's ':' - or an IP literal's ']'. The ranges come from the first URI: two equal
;   ones have the same, and characters that delimit them are no letters, so a URI of another
;   shape differs from the first exactly where a delimiter stands. Clobbers rcx, r8-r11 and the
;   flags.
; -----------------------------------------------------------------------------
align 16
rv_uri_equal:
    push    r12
    push    r13
    push    r14                             ; (three pushes: no call below)
    xor     eax, eax
    cmp     rsi, rcx
    jne     .out
    ; the scheme: to the first ':'
    xor     r12d, r12d
.scheme:
    cmp     r12, rsi
    jae     .exact_all                      ; no ':' - no scheme: every octet exactly
    cmp     byte [rdi + r12], ':'
    je      .scheme_end
    inc     r12
    jmp     .scheme
.scheme_end:
    ; the host's range [r13, r14): empty without an authority
    lea     r13, [r12 + 1]
    mov     r14, r13
    lea     rax, [r12 + 3]
    cmp     rax, rsi
    ja      .ranges
    cmp     byte [rdi + r12 + 1], '/'
    jne     .ranges
    cmp     byte [rdi + r12 + 2], '/'
    jne     .ranges
    mov     r13, rax                        ; the authority's start
    mov     r14, rax
.authority:
    cmp     r14, rsi
    jae     .authority_end
    movzx   eax, byte [rdi + r14]
    cmp     al, '/'
    je      .authority_end
    cmp     al, '?'
    je      .authority_end
    cmp     al, '#'
    je      .authority_end
    cmp     al, '@'
    jne     .authority_next
    lea     r13, [r14 + 1]                  ; the host starts after the last '@'
.authority_next:
    inc     r14
    jmp     .authority
.authority_end:
    mov     r8, r13                         ; the host's end: an IP literal's ']', else a ':'
    cmp     r8, r14
    jae     .host_end
    cmp     byte [rdi + r8], '['
    je      .literal
.port:
    cmp     r8, r14
    jae     .host_end
    cmp     byte [rdi + r8], ':'
    je      .host_end
    inc     r8
    jmp     .port
.literal:
    cmp     r8, r14
    jae     .host_end
    cmp     byte [rdi + r8], ']'
    je      .literal_end
    inc     r8
    jmp     .literal
.literal_end:
    inc     r8                              ; (the ']' with the host)
.host_end:
    mov     r14, r8
.ranges:
    ; [0, scheme end) caseless, [scheme end, host start) exactly, [host, host end) caseless,
    ; the rest exactly
    xor     r11d, r11d
.octet:
    cmp     r11, rsi
    jae     .yes
    movzx   eax, byte [rdi + r11]
    movzx   ecx, byte [rdx + r11]
    cmp     r11, r12
    jb      .fold                           ; the scheme
    cmp     r11, r13
    jb      .compare
    cmp     r11, r14
    jae     .compare
.fold:
    lea     r8d, [rax - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .b_fold
    or      eax, 0x20
.b_fold:
    lea     r8d, [rcx - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      .compare
    or      ecx, 0x20
.compare:
    cmp     eax, ecx
    jne     .no
    inc     r11
    jmp     .octet
.exact_all:
    mov     rcx, rsi
    test    rcx, rcx
    jz      .yes
    push    rsi
    push    rdi
    mov     rsi, rdx
    repe    cmpsb
    pop     rdi
    pop     rsi
    jne     .no
.yes:
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; rv_expand: rdi = room (RV_CANON_MAX octets), rsi = a Name's DER (a CRL issuer's), rdx = its
;   octets, rcx = an RDN's contents (a nameRelativeToCRLIssuer: its AttributeTypeAndValues), r8 =
;   their octets -> rax = the octets of the Name written (the name's RDNs, then that RDN as one
;   more: the distribution point's full name, RFC 5280 4.2.1.13), or -1 when it would pass the
;   room. Clobbers rcx, rdx, rsi, rdi, r8-r11 and the flags.
; -----------------------------------------------------------------------------
align 16
rv_expand:
    ; the name's contents: past its tag and length (2 octets, or 2 + n for a long form)
    movzx   eax, byte [rsi + 1]
    mov     r9d, 2
    test    al, 0x80
    jz      .short
    and     eax, 0x7F
    add     r9, rax
.short:
    lea     r10, [rsi + r9]                 ; the RDNs
    mov     r11, rdx
    sub     r11, r9                         ; their octets
    mov     rsi, rcx                        ; (the RDN's contents, kept in rsi)
    ; the RDN's element: 0x31, its length, its contents
    mov     rax, r8
    call    .length_octets
    lea     r9, [r11 + rax + 1]
    add     r9, r8                          ; the new Name's contents
    mov     rax, r9
    call    .length_octets
    lea     rax, [r9 + rax + 1]             ; the whole
    cmp     rax, RV_CANON_MAX
    ja      .too_long
    push    rax
    push    rsi
    mov     byte [rdi], 0x30
    inc     rdi
    mov     rax, r9
    call    .length_write
    mov     rcx, r11
    mov     rsi, r10
    rep     movsb                           ; the name's RDNs
    pop     rsi
    mov     byte [rdi], 0x31
    inc     rdi
    mov     rax, r8
    call    .length_write
    mov     rcx, r8
    rep     movsb                           ; the RDN
    pop     rax
    ret
.too_long:
    mov     rax, -1
    ret

; .length_octets (local): rax = a length (under 2^16) -> rax = the octets DER writes it in.
.length_octets:
    cmp     rax, 128
    jb      .one
    cmp     rax, 256
    jb      .two
    mov     eax, 3
    ret
.one:
    mov     eax, 1
    ret
.two:
    mov     eax, 2
    ret

; .length_write (local): rdi = where, rax = a length (under 2^16) -> its DER octets written, rdi
; past them. Clobbers rdx.
.length_write:
    cmp     rax, 128
    jb      .write_one
    cmp     rax, 256
    jb      .write_two
    mov     byte [rdi], 0x82
    mov     edx, eax
    shr     edx, 8
    mov     [rdi + 1], dl
    mov     [rdi + 2], al
    add     rdi, 3
    ret
.write_two:
    mov     byte [rdi], 0x81
    mov     [rdi + 1], al
    add     rdi, 2
    ret
.write_one:
    mov     [rdi], al
    inc     rdi
    ret

; -----------------------------------------------------------------------------
; rv_ocsp (7b): rbx = the context (.ocsp_count responses, one at least) -> eax 1 when an authentic
;   single response of the certificate's CertID revoked it (.status REVOKED, .reason its CRLReason:
;   a permanent one current or not, a hold when it is the newest current word); 2 when the newest
;   current authentic one says good; 0 when none determined it (.why raised - WHY_UNKNOWN when the
;   newest says unknown, the freshness and authority reasons of the others). (7c) On 1 and 2,
;   .ocsp_word is 1 + the index of the response whose word was taken (a newer candidate of a later
;   response replaces an older one's: the newest's index, whatever the order). This file's header
;   has the rules. Each response is read once; its authority is judged once, at its first single
;   response that needs it (OC_AUTH). Frame: the response, a single response and the cursor, the
;   CertID digests per hash (made once a certificate: rv_ocsp_slot), the issuer key's bits, the
;   walk, the best so far. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OC_SLOT         equ 192                     ; a hash's digests: the certificate's issuer field's, the
OC_KEY          equ 64                      ;   issuer key bits' (+ 64), the issuer's subject's (+ 128:
OC_SUBJECT      equ 128                     ;   made only when its octets are another encoding)
OC_RESPONSE     equ 0                                           ; httpasm_ocsp_response (160)
OC_SINGLE       equ OC_RESPONSE + httpasm_ocsp_response_size    ; httpasm_ocsp_single (96)
OC_CURSOR       equ OC_SINGLE + httpasm_ocsp_single_size        ; httpasm_ocsp_cursor (16)
OC_DIGESTS      equ OC_CURSOR + httpasm_ocsp_cursor_size        ; hash code n's at + n x OC_SLOT
OC_HAVE         equ OC_DIGESTS + 6 * OC_SLOT    ; (dword) bit n: hash n's digests made
OC_AUTH         equ OC_HAVE + 4             ; (dword) the response's authority: 0 not judged, 1 authentic, 2 not
OC_BITS         equ OC_HAVE + 8             ; the issuer key's subjectPublicKey bits
OC_BITS_LEN     equ OC_BITS + 8
OC_INDEX        equ OC_BITS_LEN + 8         ; the next response's index
OC_BEST_TIME    equ OC_INDEX + 8            ; the newest current authentic single response's thisUpdate
OC_BEST_RANK    equ OC_BEST_TIME + 8        ; (dword) and its rank (OC_RANK_*; 0: none yet)
OC_RANK         equ OC_BEST_RANK + 4        ; (dword) the rank of the one judged now
OC_ALT          equ OC_RANK + 4             ; (dword) 1 when the issuer's subject is other octets than
                                            ; the certificate's issuer field (its digest made too)
OC_BEST_INDEX   equ OC_ALT + 4              ; (dword, 7c) 1 + the best's response index (ha_rv.ocsp_word
                                            ; once it is the word taken): OC_INDEX when it was found
OC_FRAME        equ OC_BEST_INDEX + 4       ; (1480: 8 mod 16 - rsp 16-aligned at the calls)
    times -(OC_FRAME % 16 != 8) db 0

align 16
rv_ocsp:
    RV_PUSH
    sub     rsp, OC_FRAME
    mov     rbp, rsp
    xor     eax, eax
    mov     [rbp + OC_HAVE], eax            ; no digest made yet
    mov     [rbp + OC_BEST_RANK], eax       ; no word yet
    mov     [rbp + OC_INDEX], rax
    ; the issuer key's bits, once: a CertID's issuerKeyHash, byKey's KeyHash
    mov     rdi, [rbx + ha_rv.issuer_spki]
    mov     rsi, [rbx + ha_rv.issuer_spki_len]
    call    ha_key_bits
    test    rax, rax
    jz      .none                           ; (never: path validation read the issuer's key from it)
    mov     [rbp + OC_BITS], rax
    mov     [rbp + OC_BITS_LEN], rdx
    ; the issuer's subject: the certificate's issuer field octet for octet (the common case: a CA
    ; writes its subject as its children's issuer), or another encoding of the same name - path
    ; validation compared them by RFC 5280 7.1 -, whose hash a CertID made as OpenSSL and Go make
    ; it then carries (rv_ocsp_matches takes either)
    mov     dword [rbp + OC_ALT], 0
    mov     rax, [rbx + ha_rv.cert]
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    cmp     rcx, [rbx + ha_rv.issuer_subject_len]
    jne     .alternative
    mov     rsi, [rax + httpasm_certificate.issuer]
    mov     rdi, [rbx + ha_rv.issuer_subject]
    repe    cmpsb                           ; (a Name has two octets at least: rcx > 0)
    je      .response
.alternative:
    mov     dword [rbp + OC_ALT], 1
.response:
    mov     rcx, [rbp + OC_INDEX]
    cmp     rcx, [rbx + ha_rv.ocsp_count]
    jae     .decided
    inc     qword [rbp + OC_INDEX]
    mov     rax, [rbx + ha_rv.ocsp]
    mov     rsi, [rax + rcx * 8]
    mov     rax, [rbx + ha_rv.ocsp_lengths]
    mov     rdx, [rax + rcx * 8]
    lea     rdi, [rbp + OC_RESPONSE]
    call    httpasm_ocsp_response_read
    test    eax, eax
    jnz     .response                       ; not a response: it names no certificate
    cmp     dword [rbp + OC_RESPONSE + httpasm_ocsp_response.status], HTTPASM_OCSP_SUCCESSFUL
    jne     .response                       ; an error status: no certificate's status in it
    cmp     dword [rbp + OC_RESPONSE + httpasm_ocsp_response.unknown_critical], 0
    jne     .response                       ; a critical extension not understood: not to be used
                                            ; (6960 4.1.2, 5280 4.2's rule for Extensions)
    mov     dword [rbp + OC_AUTH], 0        ; its authority not judged yet
    lea     rdi, [rbp + OC_CURSOR]
    lea     rsi, [rbp + OC_RESPONSE]
    call    httpasm_ocsp_cursor_init
.single:
    lea     rdi, [rbp + OC_CURSOR]
    lea     rsi, [rbp + OC_SINGLE]
    call    httpasm_ocsp_next
    cmp     eax, 1
    jne     .response                       ; the end (-1: never - the response read whole)
    call    rv_ocsp_matches
    test    eax, eax
    jz      .single                         ; another certificate's
    cmp     dword [rbp + OC_SINGLE + httpasm_ocsp_single.unknown_critical], 0
    jne     .single                         ; a critical extension not understood: not to be used
    cmp     dword [rbp + OC_SINGLE + httpasm_ocsp_single.status], HTTPASM_OCSP_REVOKED
    jne     .current
    ; ---- revoked for good - a reason other than certificateHold, or none (unspecified): authentic
    ; is enough, current or not (revocation is permanent, so a stale statement of it is what a
    ; fresh one would say, and an attacker who withholds newer responses cannot take it back)
    test    dword [rbp + OC_SINGLE + httpasm_ocsp_single.flags], HTTPASM_OCSP_REASON
    jz      .permanent
    cmp     dword [rbp + OC_SINGLE + httpasm_ocsp_single.reason], RV_HOLD
    je      .current                        ; a hold: the newest current word, as for a CRL
.permanent:
    call    rv_ocsp_authentic
    test    eax, eax
    jz      .single
    mov     dword [rbx + ha_rv.status], HA_RV_REVOKED
    mov     eax, [rbp + OC_SINGLE + httpasm_ocsp_single.reason]     ; (0 when absent: unspecified)
    mov     [rbx + ha_rv.reason], eax
    mov     eax, [rbp + OC_INDEX]           ; (7c) this response's word taken: 1 + its index (OC_INDEX
    mov     [rbx + ha_rv.ocsp_word], eax    ; was stepped past it when it was read)
    mov     eax, 1
    jmp     .out
.current:
    ; ---- good, on hold, unknown: current alone - RFC 9919 5: nextUpdate present (absent: the
    ; response rejected), thisUpdate <= time <= nextUpdate (6960 4.2.2.1's unreliable ones out)
    test    dword [rbp + OC_SINGLE + httpasm_ocsp_single.flags], HTTPASM_OCSP_NEXT_UPDATE
    jz      .stale
    mov     rax, [rbx + ha_rv.time]
    cmp     rax, [rbp + OC_SINGLE + httpasm_ocsp_single.this_update]
    jl      .early
    cmp     rax, [rbp + OC_SINGLE + httpasm_ocsp_single.next_update]
    jg      .stale
    ; its rank: of one thisUpdate, a hold before good before unknown (a statement of revocation
    ; first, a statement of status before none)
    mov     ecx, OC_RANK_GOOD
    mov     edx, OC_RANK_HOLD
    mov     eax, [rbp + OC_SINGLE + httpasm_ocsp_single.status]
    cmp     eax, HTTPASM_OCSP_REVOKED
    cmove   ecx, edx
    mov     edx, OC_RANK_UNKNOWN
    cmp     eax, HTTPASM_OCSP_UNKNOWN
    cmove   ecx, edx
    mov     [rbp + OC_RANK], ecx
    ; one the best so far outranks - older, or as new and of no higher rank - changes nothing, so its
    ; signature is spared: the best is authentic, and the answer is the newest authentic word
    ; whatever order the responses come in
    cmp     dword [rbp + OC_BEST_RANK], 0
    je      .candidate
    mov     rax, [rbp + OC_SINGLE + httpasm_ocsp_single.this_update]
    cmp     rax, [rbp + OC_BEST_TIME]
    jg      .candidate
    jl      .single
    cmp     ecx, [rbp + OC_BEST_RANK]
    jbe     .single
.candidate:
    call    rv_ocsp_authentic
    test    eax, eax
    jz      .single
    mov     rax, [rbp + OC_SINGLE + httpasm_ocsp_single.this_update]
    mov     [rbp + OC_BEST_TIME], rax
    mov     eax, [rbp + OC_RANK]
    mov     [rbp + OC_BEST_RANK], eax
    mov     eax, [rbp + OC_INDEX]           ; (7c) whose it is: 1 + the response's index
    mov     [rbp + OC_BEST_INDEX], eax
    jmp     .single
.early:
    RV_WHY  HTTPASM_REVOCATION_WHY_NOT_YET_VALID
    jmp     .single
.stale:
    RV_WHY  HTTPASM_REVOCATION_WHY_STALE
    jmp     .single
.decided:
    ; ---- every response read: the newest current authentic word
    mov     eax, [rbp + OC_BEST_RANK]
    cmp     eax, OC_RANK_HOLD
    je      .hold
    cmp     eax, OC_RANK_GOOD
    je      .good
    cmp     eax, OC_RANK_UNKNOWN
    jne     .none
    RV_WHY  HTTPASM_REVOCATION_WHY_UNKNOWN  ; its responder knows nothing of it: the CRLs decide
.none:
    xor     eax, eax                        ; (no word taken: .ocsp_word stays 0)
    jmp     .out
.good:
    mov     eax, [rbp + OC_BEST_INDEX]      ; (7c) the good's response: its word taken (a CRL's
    mov     [rbx + ha_rv.ocsp_word], eax    ; listing may still overrule it: ha_revocation_check)
    mov     eax, 2
    jmp     .out
.hold:
    mov     dword [rbx + ha_rv.status], HA_RV_REVOKED
    mov     dword [rbx + ha_rv.reason], RV_HOLD
    mov     eax, [rbp + OC_BEST_INDEX]      ; (7c) the hold's response: its word taken
    mov     [rbx + ha_rv.ocsp_word], eax
    mov     eax, 1
.out:
    add     rsp, OC_FRAME
    RV_POP
    ret

; -----------------------------------------------------------------------------
; rv_ocsp_slot (7b): rbx = the context, rbp = rv_ocsp's frame, edi = a hash code (SHA-1, SHA-256,
;   -384, -512) -> rax = its slot in OC_DIGESTS: that hash of the certificate's issuer field (its
;   DER as the certificate holds it: a CertID's issuerNameHash, 6960 4.1.1), at + OC_KEY of the
;   issuer key's bits (issuerKeyHash; SHA-1's is byKey's KeyHash too), and - when the issuer's
;   subject is another encoding (OC_ALT) - at + OC_SUBJECT of that subject (the name hash OpenSSL
;   and Go make) - made at the first need, once a certificate (OC_HAVE).
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_ocsp_slot:
    push    r12
    push    r13
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the calls)
    mov     r12d, edi
    imul    r13d, edi, OC_SLOT              ; (the code's slot: a few hundred octets in)
    lea     r13, [rbp + OC_DIGESTS + r13]
    bt      dword [rbp + OC_HAVE], r12d
    jc      .made
    mov     edi, r12d
    mov     rax, [rbx + ha_rv.cert]
    mov     rsi, [rax + httpasm_certificate.issuer]
    mov     rdx, [rax + httpasm_certificate.issuer_length]
    mov     rcx, r13
    call    ha_ocsp_digest
    mov     edi, r12d
    mov     rsi, [rbp + OC_BITS]
    mov     rdx, [rbp + OC_BITS_LEN]
    lea     rcx, [r13 + OC_KEY]
    call    ha_ocsp_digest
    cmp     dword [rbp + OC_ALT], 0
    je      .both
    mov     edi, r12d
    mov     rsi, [rbx + ha_rv.issuer_subject]
    mov     rdx, [rbx + ha_rv.issuer_subject_len]
    lea     rcx, [r13 + OC_SUBJECT]
    call    ha_ocsp_digest
.both:
    bts     dword [rbp + OC_HAVE], r12d
.made:
    mov     rax, r13
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; rv_ocsp_matches (7b): rbx = the context, rbp = rv_ocsp's frame (OC_SINGLE a single response) ->
;   eax 1 when its CertID names the certificate (6960 4.1.1): a hash the library makes,
;   issuerNameHash that hash of the certificate's issuer field - or of the issuer's subject, where
;   that is another encoding of the name (OpenSSL's and Go's CertIDs hash the subject; either names
;   the CA path validation chained to, and the key hash binds its key) -, issuerKeyHash of its
;   issuer key's bits (rv_ocsp_slot), serialNumber's contents the certificate's serial's octets
;   (DER's INTEGER: one encoding a value); else 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_ocsp_matches:
    push    r12
    push    r13
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the call)
    xor     eax, eax
    mov     edi, [rbp + OC_SINGLE + httpasm_ocsp_single.hash]
    test    edi, edi
    jz      .out                            ; a hash the library does not make: no certificate's
    mov     r12d, edi
    call    rv_ocsp_slot
    mov     r13, rax
    lea     rcx, [rel rv_digest_octets]
    mov     ecx, [rcx + r12 * 4]            ; the hash's octets
    cmp     [rbp + OC_SINGLE + httpasm_ocsp_single.name_hash_length], rcx
    jne     .no
    cmp     [rbp + OC_SINGLE + httpasm_ocsp_single.key_hash_length], rcx
    jne     .no
    mov     rdx, rcx
    mov     rsi, [rbp + OC_SINGLE + httpasm_ocsp_single.name_hash]
    mov     rdi, r13
    repe    cmpsb                           ; (rcx 20 at least: a digest)
    je      .key
    cmp     dword [rbp + OC_ALT], 0
    je      .no
    mov     rsi, [rbp + OC_SINGLE + httpasm_ocsp_single.name_hash]
    lea     rdi, [r13 + OC_SUBJECT]         ; the issuer's subject's encoding of the name
    mov     rcx, rdx
    repe    cmpsb
    jne     .no
.key:
    mov     rsi, [rbp + OC_SINGLE + httpasm_ocsp_single.key_hash]
    lea     rdi, [r13 + OC_KEY]
    mov     rcx, rdx
    repe    cmpsb
    jne     .no
    mov     rax, [rbx + ha_rv.cert]
    mov     rcx, [rax + httpasm_certificate.serial_length]
    cmp     rcx, [rbp + OC_SINGLE + httpasm_ocsp_single.serial_length]
    jne     .no
    mov     rsi, [rax + httpasm_certificate.serial]
    mov     rdi, [rbp + OC_SINGLE + httpasm_ocsp_single.serial]
    repe    cmpsb                           ; (an INTEGER has one octet at least)
    jne     .no
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; rv_ocsp_authentic (7b): rbx = the context, rbp = rv_ocsp's frame (OC_RESPONSE the response,
;   OC_AUTH its judgment so far) -> eax 1 when the response is authentic for the certificate's
;   issuer (6960 4.2.2.2, RFC 9919 8.2): signed by the issuer's own key - its responderID naming the
;   issuer (byKey: SHA-1 of the issuer key's bits; byName: the certificate's issuer field, by RFC
;   5280 7.1) and the working key verifying it - or by a delegated responder among its
;   certificates (rv_responder: tried too when a responderID naming the issuer fails, as a
;   responder's certificate may carry the issuer's name); else 0 (.why raised). Judged once a
;   response: its other single responses take the same answer. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_ocsp_authentic:
    sub     rsp, 8                          ; (rsp 16-aligned at the calls)
    mov     eax, [rbp + OC_AUTH]
    test    eax, eax
    jnz     .judged
    ; ---- the issuer itself: the responderID names it
    cmp     dword [rbp + OC_RESPONSE + httpasm_ocsp_response.responder_kind], HTTPASM_OCSP_BY_KEY
    jne     .by_name
    mov     edi, HTTPASM_HASH_SHA1
    call    rv_ocsp_slot
    lea     rdi, [rax + OC_KEY]             ; SHA-1 of the issuer key's bits
    mov     rsi, [rbp + OC_RESPONSE + httpasm_ocsp_response.responder]
    mov     ecx, 20                         ; (byKey's KeyHash: 20 octets, the reader's rule)
    repe    cmpsb
    jne     .delegated
    jmp     .issuer
.by_name:
    mov     rdi, [rbp + OC_RESPONSE + httpasm_ocsp_response.responder]
    mov     rsi, [rbp + OC_RESPONSE + httpasm_ocsp_response.responder_length]
    mov     rax, [rbx + ha_rv.cert]
    mov     rdx, [rax + httpasm_certificate.issuer]
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .delegated
.issuer:
    ; its signature by the issuer's key: the working key, the one that verified the certificate
    mov     rdi, [rbx + ha_rv.key]
    lea     rsi, [rbp + OC_RESPONSE]
    call    rv_ocsp_verify
    test    eax, eax
    jz      .authentic
.delegated:
    ; ---- a responder the issuer authorized, among the response's certificates
    lea     rdi, [rbp + OC_RESPONSE]
    call    rv_responder
    test    eax, eax
    jnz     .authentic
    mov     dword [rbp + OC_AUTH], 2
    xor     eax, eax
    add     rsp, 8
    ret
.authentic:
    mov     dword [rbp + OC_AUTH], 1
    mov     eax, 1
    add     rsp, 8
    ret
.judged:
    ; judged before: 1 authentic, 2 not
    xor     ecx, ecx
    cmp     eax, 1
    sete    cl
    mov     eax, ecx
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; rv_ocsp_verify (7b): rbx = the context, rdi = a key (httpasm_public_key), rsi = a read response
;   -> eax 0 when the key made the response's signature over its tbsResponseData under its
;   signatureAlgorithm (6960 4.2.1: the signature over ResponseData's DER), else -1 with .why
;   raised (WHY_ALGORITHM for an algorithm the library does not verify - SHA-1's among them -,
;   else WHY_SIGNATURE). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
rv_ocsp_verify:
    sub     rsp, 24                         ; (rsp 16-aligned at the call; [rsp] the 7th argument)
    mov     rax, rsi
    mov     rcx, [rax + httpasm_ocsp_response.signature_length]
    mov     [rsp], rcx
    mov     rsi, [rax + httpasm_ocsp_response.signature_algorithm]
    mov     rdx, [rax + httpasm_ocsp_response.signature_algorithm_length]
    mov     rcx, [rax + httpasm_ocsp_response.tbs]
    mov     r8, [rax + httpasm_ocsp_response.tbs_length]
    mov     r9, [rax + httpasm_ocsp_response.signature]
    call    httpasm_signature_verify
    add     rsp, 24
    test    eax, eax
    jz      .out
    mov     ecx, HTTPASM_REVOCATION_WHY_SIGNATURE
    mov     edx, HTTPASM_REVOCATION_WHY_ALGORITHM
    cmp     eax, -4
    cmove   ecx, edx
    cmp     ecx, [rbx + ha_rv.why]
    jbe     .bad
    mov     [rbx + ha_rv.why], ecx
.bad:
    mov     eax, -1
.out:
    ret

; -----------------------------------------------------------------------------
; rv_responder (7b): rbx = the context, rdi = a read response -> eax 1 when one of its certificates
;   is a responder the certificate's issuer authorized (6960 4.2.2.2) and its key made the
;   response's signature; else 0 (.why raised: WHY_ISSUER for a responder not authorized - none
;   named, not issued by the issuer's key, without id-kp-OCSPSigning, not current, revoked -,
;   WHY_KEY_USAGE for one whose keyUsage does not allow signing, the signature's own reasons).
;   A candidate is a certificate the responderID names - byKey: SHA-1 of its key's bits; byName: its
;   subject, by RFC 5280 7.1 - judged in order:
;   - issued by the certificate's issuer: its issuer field the certificate's issuer (7.1), its
;     signature by the issuer's very key ("signed by the same key": 4.2.2.2 - a delegation the
;     issuer made under another key of its name does not count);
;   - no critical extension the library does not process (RFC 5280 4.2); extKeyUsage holding
;     id-kp-OCSPSigning itself (4.2.2.2: anyExtendedKeyUsage designates no delegation); keyUsage,
;     when present, with digitalSignature or nonRepudiation (5280 4.2.1.12: the bits consistent
;     with signing OCSP responses);
;   - current at the validation's time;
;   - its key read (into the spare key slot: free while OCSP is judged, and done with before the
;     nested check below may read an indirect CRL issuer's key into it) and the response's
;     signature by it;
;   - not revoked: id-pkix-ocsp-nocheck trusts it for its lifetime (4.2.2.2.1); else the store's
;     CRLs judge it as any certificate of its issuer - a nested ha_revocation_check on a copy of
;     the context (the same issuer, key, path and anchor; no OCSP, so it nests once at most) -
;     whose undetermined status passes under HTTPASM_REVOCATION_SOFT alone (the local policy
;     4.2.2.2.1 leaves to the client).
;   Registers: r12 the response, r13 the candidate's DER. Frame: the candidate, its extensions, the
;   nested context, an element, SHA-1 of its key's bits, the walk.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RS_CERT     equ 0                                       ; httpasm_certificate (152)
RS_EXT      equ RS_CERT + httpasm_certificate_size      ; httpasm_x509_extensions (320)
RS_RV       equ RS_EXT + httpasm_x509_extensions_size   ; ha_rv: the nested check's context
RS_E1       equ RS_RV + ((ha_rv_size + 7) & ~7)         ; httpasm_asn1 (32)
RS_SHA1     equ RS_E1 + 32                              ; SHA-1 of a candidate's key bits (20)
RS_NEXT     equ RS_SHA1 + 24                            ; the next certificate
RS_END      equ RS_NEXT + 8                             ; the certificates' end
RS_FRAME    equ ((RS_END + 8 + 8 + 15) & ~15) - 8       ; (8 mod 16: rsp 16-aligned at the calls)
    times -(RS_FRAME % 16 != 8) db 0
    times -(RS_FRAME < RS_END + 8) db 0
    times -(HA_RV_IN_SIZE % 8 != 0) db 0    ; (the nested copy moves the "in" fields by qwords)

align 16
rv_responder:
    RV_PUSH
    sub     rsp, RS_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the response
    mov     rax, [r12 + httpasm_ocsp_response.certs]
    mov     [rbp + RS_NEXT], rax
    add     rax, [r12 + httpasm_ocsp_response.certs_length]
    mov     [rbp + RS_END], rax
.candidate:
    mov     r13, [rbp + RS_NEXT]
    cmp     r13, [rbp + RS_END]
    jae     .unauthorized
    lea     rdi, [rbp + RS_E1]
    mov     rsi, r13
    mov     rdx, [rbp + RS_END]
    sub     rdx, r13
    mov     ecx, HTTPASM_ASN1_DER
    call    httpasm_asn1_read
    test    eax, eax
    jnz     .unauthorized                   ; (never: the response read every certificate whole)
    mov     rax, [rbp + RS_E1 + httpasm_asn1.length]
    add     [rbp + RS_NEXT], rax
    lea     rdi, [rbp + RS_CERT]
    mov     rsi, r13
    mov     rdx, rax
    call    httpasm_certificate_read
    test    eax, eax
    jnz     .candidate                      ; (never: as above)
    ; ---- the one the responderID names
    cmp     dword [r12 + httpasm_ocsp_response.responder_kind], HTTPASM_OCSP_BY_KEY
    jne     .by_name
    mov     rdi, [rbp + RS_CERT + httpasm_certificate.spki]
    mov     rsi, [rbp + RS_CERT + httpasm_certificate.spki_length]
    call    ha_key_bits
    test    rax, rax
    jz      .candidate                      ; no key's bits: the certificate reader checks its spki a
                                            ; SEQUENCE alone (its inside is the key reader's), so a
                                            ; certificate of certs may hold none - it names no one
    mov     rdi, rax
    mov     rsi, rdx
    lea     rdx, [rbp + RS_SHA1]
    call    httpasm_sha1
    lea     rdi, [rbp + RS_SHA1]
    mov     rsi, [r12 + httpasm_ocsp_response.responder]
    mov     ecx, 20
    repe    cmpsb
    jne     .candidate
    jmp     .named
.by_name:
    mov     rdi, [r12 + httpasm_ocsp_response.responder]
    mov     rsi, [r12 + httpasm_ocsp_response.responder_length]
    mov     rdx, [rbp + RS_CERT + httpasm_certificate.subject]
    mov     rcx, [rbp + RS_CERT + httpasm_certificate.subject_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .candidate
.named:
    ; ---- issued by the certificate's issuer: its name, and its very key (4.2.2.2)
    mov     rdi, [rbp + RS_CERT + httpasm_certificate.issuer]
    mov     rsi, [rbp + RS_CERT + httpasm_certificate.issuer_length]
    mov     rax, [rbx + ha_rv.cert]
    mov     rdx, [rax + httpasm_certificate.issuer]
    mov     rcx, [rax + httpasm_certificate.issuer_length]
    call    httpasm_name_equal
    cmp     eax, 1
    jne     .refused
    lea     rdi, [rbp + RS_CERT]
    mov     rsi, [rbx + ha_rv.key]
    call    httpasm_certificate_verify
    test    eax, eax
    jnz     .refused
    ; ---- its extensions: none critical unprocessed, id-kp-OCSPSigning, keyUsage allowing signing
    lea     rdi, [rbp + RS_EXT]
    lea     rsi, [rbp + RS_CERT]
    call    httpasm_certificate_extensions
    test    eax, eax
    jnz     .refused
    cmp     dword [rbp + RS_EXT + httpasm_x509_extensions.unknown_critical], 0
    jne     .refused
    test    dword [rbp + RS_EXT + httpasm_x509_extensions.ext_key_usage], HTTPASM_EKU_OCSP_SIGNING
    jz      .refused                        ; (0 without extKeyUsage)
    test    dword [rbp + RS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_KEY_USAGE
    jz      .current
    test    dword [rbp + RS_EXT + httpasm_x509_extensions.key_usage], RV_SIGNING
    jnz     .current
    RV_WHY  HTTPASM_REVOCATION_WHY_KEY_USAGE
    jmp     .candidate
.current:
    mov     rax, [rbx + ha_rv.time]
    cmp     rax, [rbp + RS_CERT + httpasm_certificate.not_before]
    jl      .refused
    cmp     rax, [rbp + RS_CERT + httpasm_certificate.not_after]
    jg      .refused
    ; ---- its key, and the response's signature by it
    mov     rdi, [rbx + ha_rv.spare_key]
    mov     rsi, [rbp + RS_CERT + httpasm_certificate.spki]
    mov     rdx, [rbp + RS_CERT + httpasm_certificate.spki_length]
    call    httpasm_public_key_read
    test    eax, eax
    js      .algorithm                      ; a key the library does not read: none it verifies
    mov     rdi, [rbx + ha_rv.spare_key]
    mov     rsi, r12
    call    rv_ocsp_verify
    test    eax, eax
    jnz     .candidate                      ; (.why raised)
    ; ---- not revoked
    test    dword [rbp + RS_EXT + httpasm_x509_extensions.present], HTTPASM_EXT_OCSP_NO_CHECK
    jnz     .authorized
    lea     rdi, [rbp + RS_RV]
    mov     rsi, rbx
    mov     ecx, HA_RV_IN_SIZE / 8
    rep     movsq                           ; the context's "in" fields
    lea     rax, [rbp + RS_CERT]
    mov     [rbp + RS_RV + ha_rv.cert], rax
    lea     rax, [rbp + RS_EXT]
    mov     [rbp + RS_RV + ha_rv.ext], rax
    mov     qword [rbp + RS_RV + ha_rv.ocsp_count], 0   ; its CRLs alone: no OCSP within OCSP
    lea     rdi, [rbp + RS_RV]
    call    ha_revocation_check
    mov     eax, [rbp + RS_RV + ha_rv.status]
    cmp     eax, HA_RV_UNREVOKED
    je      .authorized
    cmp     eax, HA_RV_REVOKED
    je      .refused
    test    dword [rbx + ha_rv.flags], HTTPASM_REVOCATION_SOFT
    jnz     .authorized                     ; undetermined, under the soft policy
.refused:
    RV_WHY  HTTPASM_REVOCATION_WHY_ISSUER
    jmp     .candidate
.algorithm:
    RV_WHY  HTTPASM_REVOCATION_WHY_ALGORITHM
    jmp     .candidate
.authorized:
    mov     eax, 1
    jmp     .out
.unauthorized:
    RV_WHY  HTTPASM_REVOCATION_WHY_ISSUER  ; no certificate of it is an authorized responder
    xor     eax, eax
.out:
    add     rsp, RS_FRAME
    RV_POP
    ret

; -----------------------------------------------------------------------------
; ha_revocation_args (7b): rdi = an httpasm_path_options -> eax 0 when its revocation block, if
;   any, is one a validation takes; -1 when it holds OCSP responses past
;   HTTPASM_REVOCATION_OCSP_MAX, or some without their arrays - what httpasm_path_validate and
;   httpasm_chain_verify refuse as an argument (-2, nothing read; the chain judges it before its
;   search, as it judges the policies). The responses themselves are read when judged: one that
;   does not read is no response of any certificate. Hidden: the library's alone. Clobbers rcx and
;   rdx.
; -----------------------------------------------------------------------------
global ha_revocation_args:function hidden (ha_revocation_args.end - ha_revocation_args)
align 16
ha_revocation_args:
    xor     eax, eax
    mov     rdx, [rdi + httpasm_path_options.revocation]
    test    rdx, rdx
    jz      .out                            ; none: nothing judged
    mov     rcx, [rdx + httpasm_revocation.ocsp_count]
    test    rcx, rcx
    jz      .out                            ; no responses (their arrays unread)
    cmp     rcx, HTTPASM_REVOCATION_OCSP_MAX
    ja      .bad
    cmp     qword [rdx + httpasm_revocation.ocsp], 0
    je      .bad
    cmp     qword [rdx + httpasm_revocation.ocsp_lengths], 0
    jne     .out
.bad:
    mov     eax, -1
.out:
    ret
.end:
