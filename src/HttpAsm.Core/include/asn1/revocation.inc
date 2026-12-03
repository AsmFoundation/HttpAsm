; =============================================================================
; asn1/revocation.inc - what asn1/path.asm and asn1/revocation.asm share (M3 step 7a): the
; context path validation hands RFC 5280 6.3's CRL processing - and, M3 step 7b, the OCSP
; responses judged before it (RFC 6960) - for one certificate of a path, and the layout of
; path.asm's certificate slots revocation.asm reads (an indirect CRL's issuer is looked for among
; the CAs above the certificate).
;
; The context lives in path.asm's frame for one call of ha_revocation_check: path.asm fills the
; "in" fields, revocation.asm writes the answer and keeps its state in the rest. Everything it
; points at is the validation's (the work room, the anchor, the options' store) and outlives the
; call; nothing in it is secret (certificates and CRLs are public).
; =============================================================================

; ha_rv.status: RFC 5280 6.3.2 (b)'s cert_status as the caller needs it
HA_RV_UNREVOKED     equ 0           ; not revoked: current CRLs cover every reason, (7b) a current,
                                    ; authorized OCSP response says good and no authentic CRL lists
                                    ; it, or not judged (noRevAvail, ocsp-nocheck: RFC 9608 4)
HA_RV_REVOKED       equ 1           ; listed by an authentic CRL, or (7b) revoked by an authorized
                                    ; OCSP response (.reason: its CRLReason)
HA_RV_UNDETERMINED  equ 2           ; nothing determined it (.reason: HTTPASM_REVOCATION_WHY_*)

; path.asm's certificate slots, as revocation.asm reads them (path.asm checks its own CS_*
; constants against these when it assembles)
HA_RV_SLOT          equ 512         ; a slot's size (CS_SIZE)
HA_RV_SLOT_CERT     equ 0           ; its httpasm_certificate (CS_CERT)
HA_RV_SLOT_EXT      equ 152         ; its httpasm_x509_extensions (CS_EXT)

struc ha_rv
    ; ---- in (path.asm)
    .store:         resq 1          ; const httpasm_crl_store *: the CRLs, or 0 (none: undetermined)
    .more_store:    resq 1          ; (7d) httpasm_revocation.more_crls: a second store, or 0 - the
                                    ;   walks search both as one (revocation.asm's rv_seek, rv_next,
                                    ;   rv_rank)
    .flags:         resd 1          ; httpasm_revocation.flags (HTTPASM_REVOCATION_*)
    .path_flags:    resd 1          ; httpasm_path_options.flags: STRICT, ANCHOR_AS_GIVEN
    .time:          resq 1          ; the validation's time, seconds since 1970
    .cert:          resq 1          ; const httpasm_certificate *: the certificate judged
    .ext:           resq 1          ; const httpasm_x509_extensions *: its extensions
    .key:           resq 1          ; const httpasm_public_key *: its issuer's (the working key)
    .issuer_cert:   resq 1          ; its issuer's certificate (RFC 10007's keyUsage), or 0: an
    .issuer_ext:    resq 1          ;   anchor taken as given (name and key alone): not judged
    .slots:         resq 1          ; the path's slots: certificate j's at .slots + j x HA_RV_SLOT
    .index:         resq 1          ; k: the certificate's index (its issuer is slot k + 1, or
                                    ;   the anchor when k + 1 = .count)
    .count:         resq 1          ; n: the path's certificates
    .anchor:        resq 1          ; const httpasm_trust_anchor *
    .spare_key:     resq 1          ; a key slot (path.asm's third) an indirect CRL issuer's key
                                    ;   is read into
    .canon_a:       resq 1          ; 8 KiB scratch: the issuer's canonical form; an issuing
                                    ;   distribution point's name completed under its CRL issuer
    .canon_b:       resq 1          ; 8 KiB scratch: a distribution point's name completed
    ; (7b) the OCSP responses (httpasm_revocation's), judged before the CRLs; a nested check of a
    ; delegated responder's own certificate runs with none (.ocsp_count 0: CRLs alone)
    .ocsp:          resq 1          ; const uint8_t *const *: the OCSPResponses' DER
    .ocsp_lengths:  resq 1          ; const size_t *: their octets
    .ocsp_count:    resq 1          ; 0: none
    .issuer_spki:   resq 1          ; its issuer's subjectPublicKeyInfo (slot k + 1's certificate,
    .issuer_spki_len: resq 1        ;   or the anchor's - an anchor as given too): a CertID's
                                    ;   issuerKeyHash hashes its key's bits
    .issuer_subject: resq 1         ; that certificate's subject (whole DER): what OpenSSL's and Go's
    .issuer_subject_len: resq 1     ;   clients hash for issuerNameHash, where RFC 6960 4.1.1 hashes
                                    ;   the certificate's issuer field - the same octets but where a
                                    ;   CA writes its name otherwise, and either names it
    ; ---- out (revocation.asm)
    .status:        resd 1          ; HA_RV_*
    .reason:        resd 1          ; REVOKED: the CRLReason; UNDETERMINED: a WHY_*
    ; ---- revocation.asm's state
    .mask:          resd 1          ; 6.3.2 (a) reasons_mask: ReasonFlags bits 1-8 covered
    .why:           resd 1          ; the most specific reason a CRL was passed over (WHY_*)
    .hash:          resq 1          ; XXH64 of the certificate issuer's canonical form, or 0 with
    .hashed:        resd 1          ;   .hashed 0: not made yet (made at the first need)
    .implicit:      resd 1          ; 1 while the point is 6.3.3's last step's (the issuer's name)
    .point:         resb 48         ; the distribution point processed (httpasm_distribution_point)
    .query:         resb 32         ; a CRL search (httpasm_crl_query)
    .delta_query:   resb 32         ; the delta CRLs' search
    ; the CRL issuer the point's CRLs are judged under (the certificate's issuer, or an indirect
    ; CRL's: a CA of the path above the certificate, or the anchor)
    .cur_key:       resq 1          ; its key (6.3.3 (g)'s)
    .cur_icert:     resq 1          ; its certificate (RFC 10007's keyUsage), or 0: not judged
    .cur_iext:      resq 1          ; its extensions
    .cur_name:      resq 1          ; its Name (whole DER): what a point's nameRelativeToCRLIssuer
    .cur_name_len:  resq 1          ;   extends
    .cur_relation:  resd 1          ; 1 when it is the certificate's issuer (an entry naming no
                                    ;   certificate issuer is then the certificate's), else 0
    .cur_indirect:  resd 1          ; 1 when the point names it (cRLIssuer): its CRLs must be
                                    ;   indirect (6.3.3 (b)(1))
    .listing:       resd 1          ; (7b) 1 once a current, authorized OCSP response said good:
                                    ;   the CRLs are searched for a listing alone (a permanent
                                    ;   revocation an authentic CRL states still revokes), their
                                    ;   coverage not needed
    .ocsp_word:     resd 1          ; (7c) out: 1 + the index in .ocsp of the response whose word
                                    ;   the status took - an authentic revocation, or the newest
                                    ;   current authentic hold or good -, 0 when none did (no
                                    ;   response named it, the newest said unknown and the CRLs
                                    ;   decided, or a CRL's listing overruled a good), all ones
                                    ;   when it is exempt (RFC 9608 4: not judged): path.asm's
                                    ;   httpasm_path_result.ocsp for the end entity (that minus
                                    ;   1: -2 for the exempt), how an engine knows a stapled
                                    ;   response was the one that answered (RFC 6066 8's
                                    ;   "satisfactory")
endstruc

; The context's "in" fields run from its start to .status: a nested check (a delegated OCSP
; responder's certificate) copies them whole, then sets its own certificate.
HA_RV_IN_SIZE       equ ha_rv.status
