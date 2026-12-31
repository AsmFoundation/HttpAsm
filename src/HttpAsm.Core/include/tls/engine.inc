; =============================================================================
; include/tls/engine.inc - what the TLS 1.3 engine's files share (tls/engine.asm: the connection
; and its records; tls/server.asm: the server's handshake; tls/kex.asm: key shares;
; tls/sign.asm: CertificateVerify; tls/config.asm: a server's configuration): the connection's
; states and flags, the engine's bounds, and the internal routines' contracts.
;
; The connection (httpasm_tls13_connection, httpasm_abi.inc) is one block of the caller's memory;
; every internal routine takes it in rbx and keeps rbx: the connection is the one object each
; step needs, so it stays in a callee-saved register the whole way down. Internal routines that
; can fail answer minus an alert (TLS's AlertDescription) without failing the connection
; themselves: httpasm_tls13_receive turns the first such answer into the failure (ha_tls_fail),
; so a failure is handled, sent and recorded in one place.
; =============================================================================
%ifndef HTTPASM_TLS_ENGINE_INC
%define HTTPASM_TLS_ENGINE_INC

; httpasm_tls13_connection.state: the server's places in RFC 9846 Appendix A.2, then the
; client's of Appendix A.1 from 16, so that a state names its role; CONNECTED and FAILED are both
; roles'. The server's START and WAIT_CH2 and the client's WAIT_SH read plaintext records, the
; others protected ones. The engine tests states for equality only (4e's WAIT_EOED, a server's,
; came after CONNECTED and FAILED were numbered: no order among them means anything).
TS_START            equ 0       ; waiting for the ClientHello
TS_WAIT_CH2         equ 1       ; a HelloRetryRequest sent: waiting for the second ClientHello
TS_WAIT_CERT        equ 2       ; a CertificateRequest sent: the client's Certificate (4c4)
TS_WAIT_CV          equ 3       ; its CertificateVerify (4c4)
TS_WAIT_FINISHED    equ 4       ; the client's Finished
TS_CONNECTED        equ 5       ; the handshake completed
TS_FAILED           equ 6       ; ended by an alert (.alert): every call answers it again
TS_WAIT_EOED        equ 7       ; 0-RTT accepted (4e): the client's early data under its early
                                ; traffic key, then its EndOfEarlyData (4.6)
TC_WAIT_SH          equ 16      ; the client: its ClientHello sent (the first, or the second
                                ; after a retry: TF_RETRIED), the ServerHello next
TC_WAIT_EE          equ 17      ; the ServerHello taken: EncryptedExtensions next
TC_WAIT_CERT_CR     equ 18      ; a CertificateRequest or the server's Certificate next
TC_WAIT_CERT        equ 19      ; a CertificateRequest came: the server's Certificate next
TC_WAIT_CV          equ 20      ; the server's CertificateVerify next
TC_WAIT_FINISHED    equ 21      ; the server's Finished next
; (M3 step 9) TLS 1.2's places (RFC 5246 7.3, Figures 1 and 2), the server's from 8 (after
; WAIT_EOED), the client's from 24 (after TC_WAIT_FINISHED); equality only, as TLS 1.3's. The
; ChangeCipherSpec states wait for a record, not a message: tls/engine.asm's receive takes it there.
TS12_WAIT_CERT      equ 8       ; our CertificateRequest went: the client's Certificate next
TS12_WAIT_CKE       equ 9       ; its ClientKeyExchange next
TS12_WAIT_CV        equ 10      ; its CertificateVerify next (its Certificate carried certificates)
TS12_WAIT_CCS       equ 11      ; its ChangeCipherSpec next (our read key made, not yet on)
TS12_WAIT_FINISHED  equ 12      ; its Finished next, under its key
TC12_WAIT_CERT      equ 24      ; a full handshake's ServerHello taken: the server's Certificate next
TC12_WAIT_STATUS    equ 25      ; its CertificateStatus next (the ServerHello answered our status_request)
TC12_WAIT_SKE       equ 26      ; its ServerKeyExchange next
TC12_WAIT_DONE      equ 27      ; a CertificateRequest or ServerHelloDone next
TC12_WAIT_DONE_ONLY equ 28      ; ServerHelloDone next (a CertificateRequest came)
TC12_WAIT_TICKET    equ 29      ; its NewSessionTicket next (its ServerHello answered our session_ticket)
TC12_WAIT_CCS       equ 30      ; its ChangeCipherSpec next
TC12_WAIT_FINISHED  equ 31      ; its Finished next, under its key

; httpasm_tls13_connection.flags
TF_CLIENT           equ 0x0001  ; the client's side (4d); clear: the server's
TF_COMPAT           equ 0x0002  ; the client's legacy_session_id was not empty: middlebox
                                ; compatibility (Appendix E.4: one change_cipher_spec record after
                                ; our first handshake message)
TF_SKIP_EARLY       equ 0x0004  ; early data offered and not taken: records that fail to open
                                ; under the handshake key are dropped (4.3.10)
TF_RETRIED          equ 0x0008  ; a HelloRetryRequest was sent (the server) or taken (the client)
TF_READ_KEY         equ 0x0010  ; the peer's records are protected (.read is live)
TF_WRITE_KEY        equ 0x0020  ; ours are (.write is live)
TF_PEER_CLOSED      equ 0x0040  ; the peer's close_notify arrived
TF_CLOSED           equ 0x0080  ; ours was sent
TF_PEER_FINISHED    equ 0x0100  ; the peer's Finished arrived: no change_cipher_spec from now
TF_SENT_FINISHED    equ 0x0200  ; our Finished is out: application data may be sent (0.5-RTT)
TF_POST_AUTH        equ 0x0400  ; the client offered post_handshake_auth (4c5)
TF_PEER_ALERT       equ 0x0800  ; FAILED by the peer's alert, not ours
TF_UPDATE_OWED      equ 0x1000  ; the peer asked for a KeyUpdate that the output could not take
                                ; when the request was read (it goes at once otherwise: M2 step
                                ; 6d): ours goes before our next data
TF_PEER_CHAIN       equ 0x2000  ; the peer's Certificate came: .peer_length and .peer_count
                                ; say what it held (httpasm_tls13_peer_certificates)
TF_ASKED            equ 0x4000  ; a CertificateRequest went in our flight (the server) or came in
                                ; the server's (the client: our Certificate is owed)
TF_CCS_SENT         equ 0x8000  ; the client's one change_cipher_spec is out (Appendix E.4: right
                                ; before its second flight, a second hello or its Finished's; right
                                ; after the first hello when it offers early data)
; resumption and 0-RTT (4e)
TF_RESUMED          equ 0x10000     ; a PSK from a ticket was taken (the ServerHello's pre_shared_key)
TF_EARLY_OFFERED    equ 0x20000     ; 0-RTT offered: our hello's early_data (a client), the
                                    ; client's (a server)
TF_EARLY_ACCEPTED   equ 0x40000     ; 0-RTT accepted: ours (a server), the server's
                                    ; EncryptedExtensions said so (a client)
TF_EARLY_WRITE      equ 0x80000     ; a client's: httpasm_tls13_send seals early data now (its
                                    ; early traffic key in .write)
TF_UPDATE_ASKED     equ 0x100000    ; (M2 step 6) our KeyUpdate asked the peer for one
                                    ; (update_requested) and the peer's has not come: until it
                                    ; does, ours go as update_not_requested (RFC 9846 4.7.3)
TF_OFFER_PSK        equ 0x200000    ; a client's: our hellos offer the session's PSK
TF_TICKET_REQUEST   equ 0x400000    ; a server's: the client sent ticket_request (.ticket_request)
; delegated credentials (4f3, RFC 9345)
TF_DC_ASKED         equ 0x800000    ; we asked for the peer's credential: our ClientHello offered
                                    ; delegated_credential (a client), our CertificateRequests carry
                                    ; it (a server); a peer's credential without it is
                                    ; unexpected_message (4.1.1-3, 4.1.2-1#2)
TF_PEER_DC          equ 0x1000000   ; the peer's leaf carried a credential, validated
                                    ; (ha_tls_dc_check): its CertificateVerify is the credential's key's,
                                    ; under its dc_cert_verify_algorithm (tls/sign.asm)
TF_OWN_DC           equ 0x2000000   ; we authenticate with our credential: the Certificate carrying it
                                    ; (the configuration's second message), our CertificateVerify by
                                    ; .dc_key under its scheme
; Encrypted Client Hello (4f5, RFC 9849)
TF_ECH_OFFERED      equ 0x4000000   ; a server's: an outer encrypted_client_hello came, keys of ours
                                    ; (retry configs owed in EncryptedExtensions unless accepted);
                                    ; a client's: our outer hello offers a real one (the ECH span's)
TF_ECH_ACCEPTED     equ 0x8000000   ; the inner hello is the handshake's: opened and confirmed (a
                                    ; server), or the confirmation matched (a client)
TF_ECH_REJECTED     equ 0x10000000  ; a client's: the outer hello is the handshake's (no confirmation:
                                    ; our flight declines a certificate, then ech_required after
                                    ; our Finished: RFC 9849 6.1.6, 6.1.7)
TF_ECH_GREASE       equ 0x20000000  ; a client's: our encrypted_client_hello is GREASE (6.2): a
                                    ; second hello repeats it, the server's answers are only syntax
TF_ECH_HRR          equ 0x40000000  ; a client's: the HelloRetryRequest confirmed ECH (7.2.1): the
                                    ; ServerHello must confirm it too
TFB_UPDATE_ANSWERED equ 31          ; (M2 step 6d) the bit, for bt/bts/btr (a 32-bit mask's
                                    ; complement does not fit an and's signed immediate): a
                                    ; KeyUpdate of ours answered the peer's request since our last
                                    ; application data - further requests share that answer
                                    ; (4.7.3: requests met while silent get a single update), until
                                    ; httpasm_tls13_send seals data again
TF_UPDATE_ANSWERED  equ 1 << TFB_UPDATE_ANSWERED

; (M3 step 9) The connection's .tls12 byte: TLS 1.2's state beside the 32 flag bits (all taken)
T2_ON               equ 1       ; TLS 1.2 negotiated: a server's at the ClientHello, a client's at the
                                ; ServerHello (0: TLS 1.3, or nothing negotiated yet)
T2_TICKET           equ 2       ; a NewSessionTicket goes (a server's: the hello's session_ticket
                                ; answered in our ServerHello) or comes (a client's: the
                                ; ServerHello answered ours) before the ChangeCipherSpec (RFC 5077
                                ; 3.3: owed once announced - an empty ticket when none is made).
                                ; (The abbreviated handshake, RFC 5246 7.3's Figure 2, is
                                ; .flags' TF_RESUMED, as TLS 1.3's: the event's RESUMED and
                                ; httpasm_tls13_resumed read it for both versions.)
T2_STATUS           equ 4       ; a client's: the ServerHello answered our status_request - a
                                ; CertificateStatus may follow the Certificate (RFC 6066 8-p15: or
                                ; not), the chain judged once its staple came or did not
T2_PEER_CERTIFIED   equ 8       ; a server's: the client's Certificate carried certificates (its
                                ; CertificateVerify is owed)
T2_TWO_HASHES       equ 16      ; the transcript runs under both SHA-256 and SHA-384 - .transcript the
                                ; suite's PRF hash, .auth_base the other (TLS 1.2 has no
                                ; post-handshake authentication to use it): a TLS 1.2
                                ; CertificateVerify signs every handshake message under its own
                                ; scheme's hash (RFC 5246 7.4.8), which either may be.
                                ; tls/engine.asm's ha_tls_transcript_init and _add run both while
                                ; it is set (ha_tls_transcript_digest reads either); its setter
                                ; clears it once the CertificateVerify is past or will not come
                                ; (each message then costs one hash, not two)
T2_OFFERED          equ 32      ; a client's: our hellos offer TLS 1.2 beside 1.3 (client_init: no
                                ; HTTPASM_TLS_TLS13_ONLY, no ECH offered - an ECH handshake is TLS
                                ; 1.3's, RFC 9849 7.1): TLS 1.2's suites and extensions in them,
                                ; and a ServerHello of TLS 1.2 taken (tls/client12.asm)
T2_SESSION          equ 64      ; a client's: the session offered is a TLS 1.2 one (its ticket in
                                ; session_ticket, RFC 5077 3.4; its master secret in .psk): a
                                ; ServerHello echoing our session id resumes it
T2_TICKETS_HELD     equ 128     ; a server's, of either version: a client that shows a certificate gets no ticket
                                ; before httpasm_tls13_give_tickets (httpasm_tls13_hold_tickets)

; -----------------------------------------------------------------------------
; A session (4e): what httpasm_tls13_session_save writes and httpasm_tls13_client_init takes,
; HTTPASM_TLS_SESSION_HEADER octets and the ticket. Opaque to the caller (the C header gives its
; length and its rule: it holds a secret); its fields in native order. (M3 step 9: here, not in
; tls/client.asm, since tls/client12.asm reads a TLS 1.2 session's suite too.) A TLS 1.2 session
; (CS_FLAGS' HTTPASM_TLS_TICKET_TLS12) keeps the same fields: its PSK the master secret (48), no
; age_add or early data.
; -----------------------------------------------------------------------------
CS_VERSION      equ 0                               ; HTTPASM_TLS_SESSION_VERSION
CS_FLAGS        equ 1                               ; HTTPASM_TLS_TICKET_EARLY_DATA when 0-RTT is allowed
CS_SUITE        equ 2                               ; the suite of the connection that got the ticket
CS_LIFETIME     equ 4                               ; ticket_lifetime (s)
CS_AGE_ADD      equ 8                               ; ticket_age_add
CS_EARLY        equ 12                              ; max_early_data_size
CS_RECEIVED     equ 16                              ; when the ticket came (our clock, ms)
CS_PSK_LENGTH   equ 24                              ; the PSK's octets (the suite's hash's)
CS_LIMIT        equ 26                              ; (4f) the server's record_size_limit on the
                                                    ; connection that got the ticket (0: none):
                                                    ; its 0-RTT records' bound (RFC 8449 4: records
                                                    ; go under the limits of the handshake that
                                                    ; made their keys)
CS_PSK          equ 32                              ; the PSK (48 octets of room)
CS_LEAF         equ 80                              ; SHA-256 of the server's leaf certificate
CS_AUTHENTICATED equ 112                            ; when the full handshake behind it authenticated
                                                    ; the server (our clock, ms: 4.7.1-15)
CS_SERVER_NAME  equ 120                             ; (4f) SHA-256 of the server_name it was got
                                                    ; under, lowered (zeros: none): resumed under
                                                    ; that name alone (4.7.1-5, 4.3.11-6)
CS_ALPN         equ 152                             ; (4f) SHA-256 of the protocol negotiated
                                                    ; (zeros: none): 0-RTT under it alone (4.3.10)
CS_IDENTITY     equ 184                             ; (6f) SHA-256 of the reference identity the
                                                    ; engine validated the server's chain for
                                                    ; (VS_HASH; zeros: no validation - CS_FLAGS'
                                                    ; HTTPASM_TLS_TICKET_VERIFIED clear): a
                                                    ; validating connection resumes under it alone
CS_TICKET_LENGTH equ 216                            ; the ticket's octets
CS_TICKET       equ 218                             ; the ticket: our PSK identity
    times -(CS_TICKET != HTTPASM_TLS_SESSION_HEADER) db 0
    times -(CS_ALPN != CS_SERVER_NAME + 32) db 0    ; (copied from the connection's two as one)

; -----------------------------------------------------------------------------
; The ECH span (a connection's .ech: a server's when its configuration holds ECH keys, a client's
; when it offers ECH), its areas .ech_capacity octets each (the configuration's max_message).
; A server's: the HPKE context (the first hello's, kept for a second after a retry: 7.1.1), area A
; (the HPKE info, then the payload's copy while the outer hello is AAD, then ClientHelloInner) and
; area B (EncodedClientHelloInner).
; A client's: the HPKE context (its sender's: a second outer hello seals with it, 6.1.5), the outer
; hello's transcript contexts (SHA-256 and SHA-384, until the ServerHello settles which hello the
; handshake is), the outer random, the config's public_name (its length octet first),
; maximum_name_length and kem_id, the facts client_init leaves the first hello (the HPKE info's
; octets and the public key's place in area E, where client_init copied "tls ech" || 0 ||
; ECHConfig: the caller's list need not outlive client_init), the first encrypted_client_hello's
; octets in area O, ClientHelloInner's octets in area I, the retry configs' octets; then area I (ClientHelloInner as built;
; after the handshake's hellos, the server's retry configs), area E (the HPKE info until the
; first outer hello is sealed, then EncodedClientHelloInner, sealed in place) and area O (the
; first hello's encrypted_client_hello data - real or GREASE - which a second hello repeats when
; it must keep the first's: after a retry that rejected ECH, or GREASE's 6.2.1).
; -----------------------------------------------------------------------------
ES_CONTEXT      equ 0
ES_A            equ (httpasm_hpke_context_size + 15) / 16 * 16  ; a server's area A (B after it)
ES_OUTER256     equ ES_A                                        ; a client's outer transcripts
ES_OUTER384     equ ES_OUTER256 + httpasm_sha512_ctx_size
ES_RANDOM       equ ES_OUTER384 + httpasm_sha512_ctx_size       ; the outer random (32)
ES_NAME         equ ES_RANDOM + 32                              ; [0] its octets, then public_name
ES_MAX_NAME     equ ES_NAME + 256                               ; maximum_name_length (one octet)
ES_KEM          equ ES_MAX_NAME + 2                             ; the config's kem_id (uint16)
ES_INFO         equ ES_MAX_NAME + 8                             ; the HPKE info's octets in area E
ES_KEY          equ ES_INFO + 8                                 ; pkR's offset in area E
ES_KEY_LENGTH   equ ES_KEY + 8                                  ; its octets (Npk)
ES_FIRST        equ ES_KEY_LENGTH + 8                           ; area O's extension data's octets
ES_INNER        equ ES_FIRST + 8                                ; area I's hello's octets
ES_RETRY        equ ES_INNER + 8                                ; the retry configs' octets in area I,
                                                                ; kept at EncryptedExtensions; handed
                                                                ; on (.ech_retry_length) only once the
                                                                ; server's Finished verified (6.1.6)
ES_AREAS        equ (ES_RETRY + 8 + 15) / 16 * 16               ; a client's area I (E, O after it)
ES_SERVER       equ ES_A                                        ; a server's span: + 2 areas
ES_CLIENT       equ ES_AREAS                                    ; a client's: + 3 areas

; -----------------------------------------------------------------------------
; The validation's room (6f: a connection's .verify, tls/verify.asm's), in the connection's memory
; after its other spans: the bound it was sized for, the reference identity in its canonical form
; and that form's SHA-256 (what a client's session binds), the last httpasm_chain_result, (8b) the
; last Certificate Transparency result and the leaf entry's SCT list, the chain's pointer and
; length arrays, (7c) the stapled OCSP responses' pointer and length arrays, then
; httpasm_chain_work(VS_MAX)'s room for the search.
; VS_LENGTH .. VS_RESULT is the reference area: ha_tls_verify_reference fills one in client_init's
; frame, before anything is written, and ha_tls_verify_init copies it into the room.
; -----------------------------------------------------------------------------
VS_MAX          equ 0       ; (dword) the certificates the arrays and the work hold: the
                            ; configuration's chain_max when the connection started
VS_LENGTH       equ 4       ; (word) the reference identity's octets (0: none - a server's)
VS_KIND         equ 7       ; (byte) its kind: 0 none, 1 a DNS name (ASCII letters lowered, an
                            ; absolute name's trailing dot left out), 4 / 16 an IPv4 / IPv6
                            ; address (its octets)
VS_REFERENCE    equ 8       ; its octets (256 octets of room: a name is 253 at most)
VS_HASH         equ 264     ; SHA-256 over VS_KIND and the octets: what a session binds
VS_RESULT       equ 296     ; httpasm_chain_result (64): the last validation's answer
VS_CT           equ 360     ; (8b) httpasm_ct_result (88): the last CT judgment's (TS_CT_JUDGED)
VS_SCT          equ 448     ; (8b) the peer's leaf entry's signed_certificate_timestamp data (a
                            ; SignedCertificateTimestampList, xc_sct checked its shape), or 0
VS_SCT_LENGTH   equ 456     ; its octets
VS_CERTS        equ 464     ; [VS_MAX] the received certificates' pointers, then [VS_MAX] their
                            ; lengths, then (7c) [VS_MAX] the stapled OCSP responses' pointers
                            ; and [VS_MAX] their lengths (at VS_CERTS + 16 VS_MAX: at most one
                            ; an entry, the leaf's first), then httpasm_chain_work(VS_MAX)'s room
                            ; (at VS_CERTS + 32 VS_MAX)
VS_STAPLES      equ 6       ; (7c, byte) the stapled responses the arrays hold (0: none came; at
                            ; most VS_MAX, 64): the head's one spare octet, between VS_LENGTH's
                            ; word and VS_KIND - inside the reference area init copies, so
                            ; ha_tls_peer_leaf writes it before anything reads it, every
                            ; Certificate (the reference's hash runs from VS_KIND: not over it)

; The connection's .staple byte (7c: its 32 flag bits are all taken): OCSP stapling's state and
; (8b, 8c) Certificate Transparency's.
TS_ASKED        equ 1       ; we asked for the peer's staples: our ClientHello offered
                            ; status_request (a client), our CertificateRequest carried it (a
                            ; server) - a CertificateEntry may then carry one
TS_OWN          equ 2       ; we staple: the peer asked and our configuration has the stapled
                            ; variants (a server: the hello's status_request named ocsp; a
                            ; client: the request carried status_request)
TS_PEER_LEAF    equ 4       ; the peer's leaf entry carried a staple (VS_STAPLES' first): RFC
                            ; 6066 8's "satisfactory" is then asked of it
TS_CT_ASKED     equ 8       ; (8b) we asked for the peer's SCTs: our ClientHello offered
                            ; signed_certificate_timestamp (a client), our CertificateRequest
                            ; carried it (a server) - a CertificateEntry may then carry one
TS_CT_OWN       equ 16      ; (8c) we send our SCTs: the peer asked and our configuration has a
                            ; list - the SCT twin of the variant (ha_tls_config_variant's bit 2)
TS_CT_JUDGED    equ 32      ; (8b) the peer's last validated chain had its SCTs judged: VS_CT
                            ; holds the result (cleared as each validation starts)
TS_CT_COMPLIANT equ 64      ; (8b) ...and they complied (httpasm_ct_check's 0): what a session or
                            ; ticket records (HTTPASM_TLS_TICKET_CT); cleared with TS_CT_JUDGED

; -----------------------------------------------------------------------------
; The fields ha_tls_ech_config_read fills (EC_*: a frame's or a structure's octets, 96).
; -----------------------------------------------------------------------------
EC_LENGTH       equ 0                       ; the ECHConfig's octets: 4 + its length field
EC_VERSION      equ 8                       ; version (uint16)
EC_CONFIG_ID    equ 12                      ; config_id
EC_KEM          equ 16                      ; kem_id
EC_MAX_NAME     equ 20                      ; maximum_name_length
EC_KEY          equ 24                      ; public_key, its octets
EC_KEY_LENGTH   equ 32
EC_SUITES       equ 40                      ; cipher_suites' pairs, their count
EC_SUITE_COUNT  equ 48
EC_NAME         equ 56                      ; public_name, its octets
EC_NAME_LENGTH  equ 64
EC_EXTENSIONS   equ 72                      ; the extensions' octets, their count
EC_EXTENSIONS_LENGTH equ 80
EC_SUITE        equ 88                      ; the first suite we take: kdf_id (low 16), aead_id (high 16)
EC_USABLE       equ 92                      ; 0: usable; else why it is ignored (EC_IGNORE_*)
EC_SIZE         equ 96

EC_IGNORE_VERSION   equ 1                   ; another version (9849 4: clients MUST ignore it)
EC_IGNORE_KEM       equ 2                   ; a KEM we do not have (4: MUST ignore), or a key of
                                            ; another length than its Npk
EC_IGNORE_SUITES    equ 3                   ; no suite of ours (6.1: none supported)
EC_IGNORE_NAME      equ 4                   ; a public_name 6.1.7 says to ignore
EC_IGNORE_MANDATORY equ 5                   ; a mandatory extension (high bit) we do not know (4.2)

; A signature's content in parts (4f3: tls/sign.asm's jobs, the EdDSA _parts entries): each part
; 16 octets, its address then its length; the content is their concatenation, never built. The
; CertificateVerify's is one part (64 spaces, the context string, 0, the transcript's hash); RFC
; 9345's delegation signature three (those 98 octets with its own context, the delegating
; certificate's DER, the credential with its algorithm).
HA_PART             equ 16
HA_PARTS_MAX        equ 4       ; a job's parts at most (the delegation's 3, one to spare)

; tls/sign.asm's ha_tls_request: where its signature_algorithms' schemes start (after the header,
; the empty context, the extensions' length, the extension's header and the list's length)
TE_REQUEST_SCHEMES  equ 13
; tls/delegated.asm's ha_tls_dc_offer: the delegated_credential extension's octets (its header and
; a SignatureSchemeList of 8)
TE_DC_OFFER_LENGTH  equ 22
; tls/compression.asm's ha_tls_compress_offer (4g): compress_certificate's octets at most (its
; header, the list's length octet, three algorithms)
TE_COMPRESS_OFFER_MAX equ 4 + 1 + 6
; (7c) a server's ask for the client's staples: status_request, empty, in a CertificateRequest
; (RFC 9846 4.5.1.1-3) - its header alone: 00 05 00 00
TE_STATUS_ASK_LENGTH equ 4
; (7c) a client's ask: status_request in its ClientHello - its header, then a
; CertificateStatusRequest naming ocsp with an empty responder_id_list and no request_extensions
; (RFC 6066 8): 00 05 00 05 01 00 00 00 00
TE_STATUS_OFFER_LENGTH equ 9
; (8b) the ask for the peer's SCTs: signed_certificate_timestamp, empty - a client's ClientHello's
; (RFC 6962 3.3.1), a server's CertificateRequest's (RFC 9846 4.3.2): 00 12 00 00
TE_SCT_OFFER_LENGTH equ 4

; A DelegatedCredential's fields (tls/delegated.asm's ha_tls_dc_read fills them)
DR_VALID            equ 0       ; valid_time (uint32)
DR_SCHEME           equ 4       ; dc_cert_verify_algorithm (uint32)
DR_ALGORITHM        equ 8       ; algorithm (uint32)
DR_SPKI             equ 16      ; ASN1_subjectPublicKeyInfo: its octets, their count
DR_SPKI_LENGTH      equ 24
DR_SIGNED           equ 32      ; cred || algorithm: what the delegation signed after the certificate
DR_SIGNED_LENGTH    equ 40
DR_SIGNATURE        equ 48      ; the signature, its octets
DR_SIGNATURE_LENGTH equ 56
DR_SIZE             equ 64

; A credential's check (tls/delegated.asm's ha_tls_dc_check: rdi), in the caller's memory
DK_DC               equ 0       ; the DelegatedCredential's octets
DK_DC_LENGTH        equ 8       ; their count
DK_LEAF             equ 16      ; the delegating leaf's DER
DK_LEAF_LENGTH      equ 24
DK_CERT             equ 32      ; the leaf as httpasm_certificate_read read it
DK_KEY              equ 40      ; its key as httpasm_public_key_read read it
DK_NOW              equ 48      ; the time (seconds since 1970), or DK_NO_TIME (not checked)
DK_ROLE             equ 56      ; HTTPASM_TLS_DELEGATION_SERVER or _CLIENT (uint32): its context
DK_EXPIRY           equ 64      ; out: the expiry, seconds since 1970
DK_SIZE             equ 72
DK_NO_TIME          equ -1

; A signing job (tls/sign.asm's ha_tls_sign_parts: rdi), in the caller's memory
SJ_KEY              equ 0       ; the private key (httpasm_private_key: its kind and prepared secret)
SJ_SCHEME           equ 8       ; the SignatureScheme (uint32): one the key makes (the caller's check)
SJ_COUNT            equ 12      ; the parts (uint32: 1 to HA_PARTS_MAX)
SJ_PARTS            equ 16      ; their HA_PARTs
SJ_OUT              equ 24      ; the signature's room: 1,024 octets at most (an 8192-bit modulus)
SJ_RANDOM           equ 32      ; int (*)(void *context, uint8_t *out, size_t length): 0 = filled
                                ; (RSASSA-PSS's salt, ECDSA's hedge)
SJ_RANDOM_CONTEXT   equ 40      ; its first argument
SJ_SIZE             equ 48

; (M3 step 9) TLS 1.2's meaning of a scheme, for both jobs: a job's SJ_SCHEME / VJ_SCHEME with
; HA_TLS12 set names a SignatureAndHashAlgorithm (RFC 5246 7.4.1.4.1; RFC 9846 4.2.3 maps TLS 1.3's
; codes onto it) - ECDSA's hash by the scheme's high octet (4 SHA-256, 5 SHA-384, 6 SHA-512) and its
; curve by the key (TLS 1.2 binds no curve to the code: a P-384 key signs ecdsa_secp256r1_sha256's
; SHA-256 digest), rsa_pkcs1_sha256/384/512 (0x0401, 0x0501, 0x0601) RSASSA-PKCS1-v1_5, every other
; code as TLS 1.3's (RSASSA-PSS, EdDSA). And a job whose count (SJ_COUNT, VJ_COUNT) is 0 signs or
; verifies a digest already made: its parts' pointer is that digest, of the scheme's hash's length
; - a TLS 1.2 CertificateVerify, whose content is every handshake message so far (7.4.8), signed
; over the running transcript of that hash. EdDSA never takes a digest (pure EdDSA reads the content
; twice): a count of 0 is the RSA and ECDSA schemes' alone - an EdDSA job of no parts is refused
; (signing: internal_error; verifying: illegal_parameter), never read as the empty string.
HA_TLS12            equ 0x10000

; A verification job (tls/sign.asm's ha_tls_verify_parts: rdi), in the caller's memory; all of it
; public
VJ_KEY              equ 0       ; the public key (an httpasm_public_key httpasm_public_key_read filled)
VJ_SCHEME           equ 8       ; the SignatureScheme (uint32)
VJ_COUNT            equ 12      ; the parts (uint32: 1 to HA_PARTS_MAX)
VJ_PARTS            equ 16      ; their HA_PARTs
VJ_SIGNATURE        equ 24      ; the signature
VJ_SIGNATURE_LENGTH equ 32      ; its octets
VJ_SIZE             equ 40

; ha_tls_keylog's labels (tls/keylog.asm, 4f; RFC 9850 2.1), in the order its table holds them
KL_EARLY            equ 0       ; CLIENT_EARLY_TRAFFIC_SECRET
KL_CLIENT_HS        equ 1       ; CLIENT_HANDSHAKE_TRAFFIC_SECRET
KL_SERVER_HS        equ 2       ; SERVER_HANDSHAKE_TRAFFIC_SECRET
KL_CLIENT_AP        equ 3       ; CLIENT_TRAFFIC_SECRET_0
KL_SERVER_AP        equ 4       ; SERVER_TRAFFIC_SECRET_0
KL_EXPORTER         equ 5       ; EXPORTER_SECRET
KL_CLIENT_RANDOM    equ 6       ; (M3 step 9) CLIENT_RANDOM: TLS 1.2's master secret (48 octets)
KL_COUNT            equ 7

; (M4 step 3) The QUIC span: a QUIC connection's (.quic), carved from its memory after the
; validation's room by httpasm_tls13_quic_server_init / _client_init (tls/server.asm,
; tls/client.asm), zeroed there. What QUIC needs beyond the record engine's state: the secrets the
; roles install, by level and direction, until the caller takes and discards them; the levels
; CRYPTO data is read and written at; our transport parameters' place; the peer's copied (their
; message's octets do not outlive the call that read them: the reassembly span is reused by the
; next message); a server's early-data context's hash; the QUIC version tickets are bound to.
QS_SECRETS          equ 0       ; [level 1..3][read, write]: 48 octets each, at
                                ; (level - 1) * 96 + write * 48 (a 32-octet hash's secret first)
QS_SUITES           equ QS_SECRETS + 3 * 96     ; their suites, a word each in the same order
                                ; (0-RTT's is the session's: it is made before the ServerHello)
QS_HAVE             equ QS_SUITES + 12  ; (byte) bit (level - 1) * 2 + write: that secret is held
QS_READ             equ QS_HAVE + 1     ; (byte) the level the peer's CRYPTO data is read at
QS_WRITE            equ QS_HAVE + 2     ; (byte) the level our handshake bytes go out at
QS_FLAGS            equ QS_HAVE + 3     ; (byte) QF_*
QS_INPUT            equ QS_HAVE + 4     ; (byte) the level of the CRYPTO data being read (set by
                                        ; httpasm_tls13_quic_receive): a message that ends its
                                        ; "record" (TM_BOUNDARY) with octets after it is
                                        ; PROTOCOL_VIOLATION when it moved QS_READ past this level
                                        ; (RFC 9001 4.1.3), unexpected_message when it did not (a
                                        ; ClientHello answered by a HelloRetryRequest: TLS's rule)
QS_VERSION          equ QS_HAVE + 8     ; (dword) (M4 step 4a-2) the QUIC version the connection runs
                                        ; (httpasm_tls13_quic_version; 0 until set): a server's
                                        ; tickets carry it, and a QUIC ticket resumes only under the
                                        ; version that issued it (RFC9369-5-2)
QS_PARAMS           equ QS_HAVE + 12    ; (qword, 8-aligned) our transport parameters (the caller's)
QS_PARAMS_LENGTH    equ QS_PARAMS + 8   ; their octets
QS_PEER_LENGTH      equ QS_PARAMS + 16  ; the peer's parameters' octets (QF_PEER: they came)
QS_CONTEXT          equ QS_PARAMS + 24  ; (16) a server's early-data context: SHA-256's first 16
QS_PEER             equ QS_CONTEXT + 16 ; the peer's parameters (HTTPASM_TLS_QUIC_PARAMS_MAX)
QS_SIZE             equ (QS_PEER + HTTPASM_TLS_QUIC_PARAMS_MAX + 15) & -16
    times -(QS_PARAMS % 8 != 0) db 0    ; (the qwords aligned)
    times -(QS_VERSION % 4 != 0 || QS_VERSION < QS_INPUT + 1) db 0  ; (its own aligned dword)
    times -(QS_WRITE != QS_READ + 1) db 0   ; (ha_tls_quic_install indexes QS_READ by direction)
QF_PEER             equ 1       ; the peer's transport parameters came (copied at QS_PEER)
QF_SETTLED          equ 2       ; the span is its head alone, QS_PEER octets in a settled connection's room (ha_tls_settle)

; (M4 step 3) A QUIC connection's output: each "record" a chunk of handshake octets at one level,
; unprotected (QUIC protects the packets that carry them): the record header's place holds the
; level where the content type goes, 0x0303 after it (as written: never read), and the content's
; octets, big-endian - so the flights, the hellos and every queued message keep the record
; engine's layout, and ha_tls_client_early still finds the queued hello 5 octets in.
TE_QUIC_CHUNK       equ 16384   ; a flight's chunk content at most (any size up to 2^16 - 1 would
                                ; do: QUIC cuts CRYPTO data into frames its own way)
TE_QUIC_HELLO_MAX   equ 65535   ; a hello's or a message's single chunk at most (the length field's)

; (M4 step 3) A QUIC connection's failures that are no TLS alert (RFC 9001 4.8: "a QUIC endpoint
; MUST treat any alert from TLS as fatal", but some rules are QUIC's own, PROTOCOL_VIOLATION's):
; the roles answer minus one of these as they answer minus an alert, .alert keeps it, and a QUIC
; event reports alert & 0xffff for these and HTTPASM_QUIC_CRYPTO_ERROR + the alert otherwise. A
; record connection never meets them.
TE_QUIC             equ 0x10000                 ; the mark: the low 16 bits are a transport error
TE_QUIC_VIOLATION   equ TE_QUIC | HTTPASM_QUIC_PROTOCOL_VIOLATION
TE_QUIC_PARAMETERS  equ TE_QUIC | HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR

; The engine's bounds
TE_IGNORED_MAX      equ 32      ; records that bring nothing (change_cipher_spec, empty data,
                                ; KeyUpdate, user_canceled) taken in a row at most: then
                                ; unexpected_message (BoringSSL's bound against such floods)
TE_EARLY_MAX        equ 16384   ; content octets of rejected early data dropped at least (4.3.10's
                                ; "configured max_early_data_size"; BoringSSL's bound), or the
                                ; configuration's max_early_data when larger (4e)
TE_FRESHNESS        equ 10000   ; (M2 step 6c) ms a 0-RTT hello's expected arrival (its ticket's
                                ; creation plus the client's age of it) may lie from now when a
                                ; single-use store stands for the replay filter: 8.3's freshness
                                ; check, which single use does not give (an attacker holding a
                                ; client's 0-RTT for later delivery: BoGo's ECH-Server-EarlyData-
                                ; Rejected sent an hour's skew and saw it taken); 8.3's "10 seconds"
TE_ALERT_RESERVE    equ 64      ; output octets every write but an alert's leaves free, so a
                                ; failure's alert always fits
TE_SETTLED_MESSAGE  equ 64      ; the reassembly span of a settled connection (ha_tls_settle): the one message that may still
                                ; come, a KeyUpdate, has 5 octets. No configuration's max_message is so small (512 at
                                ; least), so this capacity says that a connection has settled
TE_SETTLED_OUTPUT   equ 192     ; and the least its output span may have: a KeyUpdate's record (27 octets) with the reserve
                                ; behind it, which an alert and a close_notify (24 each) fit into
    times -(QS_PEER + TE_SETTLED_MESSAGE + TE_SETTLED_OUTPUT != HA_TLS_SETTLED_QUIC) db 0   ; (a QUIC connection's room: the head
                                ; of its span too, up to the peer's parameters)
TE_EPOCH_MAX        equ (1 << 48) - 1   ; (M2 step 6) KeyUpdates a connection sends at most (RFC
                                ; 9846 4.7.3: a sender MUST NOT let the epoch pass 2^48 - 1;
                                ; a receiver MUST NOT hold its peer to it): .write_epoch
TE_FRAGMENT         equ 16384   ; the content we put in one record at most (2^14, 5.1)
TE_REQUEST_LENGTH   equ 35      ; our CertificateRequest's octets, header included (tls/sign.asm's
                                ; ha_tls_request: an empty context, 11 signature schemes)
TE_REQUEST_LEGACY_LENGTH equ TE_REQUEST_LENGTH + 6  ; (4f2) ha_tls_request_legacy's: RFC 9963's
                                ; three legacy schemes after the 11
TE12_REQUEST_LENGTH equ 27      ; (M3 step 9) our TLS 1.2 CertificateRequest's octets, header
                                ; included (tls/sign.asm's ha_tls12_request: two certificate types,
                                ; 8 SignatureAndHashAlgorithms, no authorities)
TE12_REQUEST_SCHEMES equ 8      ; its SignatureAndHashAlgorithms: every scheme a TLS 1.2 client's
                                ; CertificateVerify may use with us (ha_tls_verify reads them there)
TE12_TICKET_ROOM    equ 10 + HTTPASM_TLS_IDENTITY_MAX   ; (M3 step 9) a TLS 1.2 NewSessionTicket at
                                ; its longest (RFC 5077 3.3: the header, ticket_lifetime_hint,
                                ; the ticket's length, then a store's identity - a sealed ticket's
                                ; HTTPASM_TLS_TICKET_LENGTH within it): tls/server12.asm's
                                ; ha_tls12_ticket_message writes into this much
; (M3 step 9) A TLS 1.2 server's flights at their longest: tls/server12.asm measures the output's
; room by these, and tls/config.asm's output_min holds each (with the alert reserve), so a caller
; that takes what is queued never meets less
TE12_HELLO          equ 4 + 2 + 32 + 1 + 2 + 1 + 2 + 5 + 4 + 6 + 4 + 4 + 6 + 4 + (4 + 2 + 256) + 4
                                ; our ServerHello but its session id and SCT list: the fixed
                                ; fields, then every extension - renegotiation_info,
                                ; extended_master_secret, ec_point_formats, server_name,
                                ; status_request, record_size_limit, session_ticket, ALPN (one name,
                                ; 255 octets at most), signed_certificate_timestamp's header
TE12_EXCHANGE       equ 4 + 4 + 133 + 4 + 1024  ; a ServerKeyExchange: P-521's point, an RSA-8192
                                ; signature (the bound whatever the key: one measure, two users)
TE12_REQUEST_ROOM   equ 64      ; a CertificateRequest (TE12_REQUEST_LENGTH) and ServerHelloDone
TE12_RESUMED_FLIGHT equ TE12_HELLO + 32 + TE12_TICKET_ROOM + HTTPASM_TLS_RECORD_HEADER \
                        + HTTPASM_TLS_RECORD_HEADER + 1 + HTTPASM_TLS_RECORD_HEADER + 8 + 16 + 16
                                ; an abbreviated handshake's flight: the ServerHello with a session
                                ; id (32 at most) and a renewed NewSessionTicket in one record (under
                                ; 2^14), our ChangeCipherSpec's record, our Finished's (its header,
                                ; explicit nonce, verify_data and its own header, tag)
TE12_TAIL           equ HTTPASM_TLS_RECORD_HEADER + TE12_TICKET_ROOM + HTTPASM_TLS_RECORD_HEADER + 1 \
                        + HTTPASM_TLS_RECORD_HEADER + 8 + 16 + 16
                                ; a full handshake's last flight: the NewSessionTicket's record,
                                ; our ChangeCipherSpec's, our Finished's
TE_COOKIE_MAX       equ 4096    ; a HelloRetryRequest's cookie a client echoes, at most (our
                                ; bound, which the output span is sized for: a longer one fails
                                ; the handshake with internal_error; OpenSSL's are a few hundred)
TE_SHARES_MAX       equ 4       ; key shares in a client's first ClientHello at most (four of the
                                ; largest still fit one record with room to spare)
TE_SESSION_TICKET_MAX equ 4096  ; a ticket a client keeps, at most (4e): a larger one is dropped,
                                ; as a client that does not resume would (4.7.1-2#2); our hello's
                                ; room is sized for one this long (OpenSSL's, with a client
                                ; certificate inside, are about 2,000 octets)

; The internal routines (rbx = the connection, kept):
;   tls/engine.asm:
;     ha_tls_draw              rdi = out, rsi = octets: the configuration's random source ->
;                              rax = 0, or -HTTPASM_TLS_ALERT_INTERNAL_ERROR when it failed
;                              (all 64 bits: a caller may hand it on as its own answer)
;     ha_tls_transcript_init   starts the transcript's hash (.hash's)
;     ha_tls_transcript_add    rsi = octets, rdx = their count: into the transcript
;     ha_tls_transcript_hash   rdi = out: the transcript's hash so far (.hash_length octets)
;     ha_tls_out_plain         esi = content type, rdx = content, rcx = its length (2^14 at
;                              most): a plaintext record at the output's end -> eax = 0, or
;                              -INTERNAL_ERROR when it does not fit
;     ha_tls_flight_begin      opens a flight: protected handshake records under .write, built
;                              in place in the output
;     ha_tls_flight_put        rsi = octets, rdx = their count: appended to the flight (records
;                              sealed as they fill) -> eax = 0, or -INTERNAL_ERROR (no room)
;     ha_tls_flight_end        seals the flight's last record -> eax = 0 or -INTERNAL_ERROR
;     ha_tls_set_read          rsi = a traffic secret, edx = the QUIC level it opens
;                              (HTTPASM_QUIC_EARLY, _HANDSHAKE, _APPLICATION): .read under the
;                              suite, TF_READ_KEY; (M4 step 3) a QUIC connection's kept in its
;                              span for that level instead (the level ignored otherwise)
;     ha_tls_set_write         rsi = a traffic secret, edx = its QUIC level: .write likewise,
;                              TF_WRITE_KEY (QUIC: the span; our handshake bytes at that level)
;   (M4 step 3) On a QUIC connection the output routines (ha_tls_out_plain, _out_split,
;   _out_record, _out_handshake, the flight) queue chunks of handshake octets (TE_QUIC_CHUNK's
;   layout) instead of records - the hellos at the Initial level, the rest at the write level -
;   and drop alerts and change_cipher_spec, which QUIC never sends (RFC 9001 4.8, 8.4).
;     ha_tls_key_update_send   esi = request_update: our KeyUpdate sealed, then our next write
;                              key (7.2) -> eax = 0, or -1 when it did not fit (nothing changed)
;   tls/server.asm:
;     ha_tls_server_message    rsi = a whole handshake message, rdx = its octets (header and
;                              body), in a state before CONNECTED -> eax = TM_* flags, or
;                              minus an alert
;   tls/client.asm (4d):
;     ha_tls_client_message    the same for a client connection, in any state but FAILED (after
;                              the handshake: NewSessionTicket and a post-handshake
;                              CertificateRequest; KeyUpdate stays tls/engine.asm's)
;   tls/kex.asm:
;     ha_tls_kex_server        edi = group, rsi = the client's share, rdx = its octets,
;                              rcx = our share's out, r8 = the shared secret's out -> rax =
;                              our share's octets | the secret's octets << 32, or minus an alert
;     ha_tls_kex_client_share  edi = group, rsi = its private parts' place, rdx = our share's
;                              out, ecx = 1 to draw new private parts (0: the second hello
;                              repeats the share they make) -> rax = the share's octets, or
;                              minus an alert
;     ha_tls_kex_client_secret edi = group, rsi = the private parts, rdx = the server's share,
;                              rcx = its octets, r8 = the secret's out -> rax = the secret's
;                              octets, or minus an alert (illegal_parameter: a share the group
;                              refuses)
;     ha_tls_kex_share_length  edi = group -> eax = the server's share's octets (0: no group)
;     ha_tls_kex_client_length edi = group -> eax = the client's share's octets, edx = its
;                              private parts' (0, 0: no group)
;   tls/sign.asm:
;     ha_tls_sign              rdi = out, rsi = the transcript's hash, edx = the scheme: our
;                              CertificateVerify's signature (the role's context string: the
;                              server's, or with TF_CLIENT the client's) under the
;                              configuration's key -> rax = its octets, or minus an alert
;     ha_tls_peer_leaf         rsi = a certificate_list, rdx = its octets: each entry without
;                              extensions and its cert_data a certificate, the leaf's key a
;                              kind the engine verifies -> eax = 0, or minus an alert
;                              (unsupported_extension, bad_certificate, unsupported_certificate)
;     ha_tls_verify            rsi = the peer's CertificateVerify (header and body), rdx =
;                              its octets: verified against the leaf kept in .peer over the
;                              transcript so far (the peer's context string: the client's, or
;                              with TF_CLIENT the server's) -> eax = 0, or minus an alert
;   tls/names.asm (4f: the server name and the protocol):
;     ha_tls_host_name_check   rsi = a name, rdx = its octets -> eax = 0 for a DNS host name a
;                              client may send (RFC 6066 3), -1 otherwise
;     ha_tls_alpn_check        rsi = a configuration's protocols, rdx = their octets -> eax = 0
;                              for a well-formed ProtocolNameList's contents, -1 otherwise
;     ha_tls_alpn_find         rsi = a list's entry, rdi = a list, rdx = its octets -> rax = the
;                              list's entry of that name, or 0
;     ha_tls_alpn_choose       rdi = our list, rsi = its octets, rdx = the client's, rcx = its
;                              octets -> rax = our first entry the client offers, or 0
;     ha_tls_name_hash         rdi = out, rsi = a host_name, rdx = its octets: SHA-256 of the
;                              name lowered (zeros: none, rdx 0); no connection needed
;     ha_tls_alpn_hash         rdi = out, rsi = a protocol's list entry (or 0): SHA-256 of its
;                              name (zeros: none)
;     ha_tls_alpn_listed       rsi = a protocol's hash, rdi = a list, rdx = its octets -> eax = 1
;                              when one of the list's names has that hash
;   tls/keylog.asm (4f):
;     ha_tls_keylog            esi = a KL_* label, rdx = a secret (.hash_length octets): the
;                              configuration's key log called with it, when there is one
;   tls/config.asm:
;     ha_tls_config_lists      rbx = a configuration (either role's): groups, suites and
;                              max_message checked or given their defaults -> eax = 0 or -1
;     ha_tls_config_chain      rbx = a configuration, rdi = chain, rsi = lengths, rdx = count,
;                              rcx = buffer, r8 = capacity: the Certificate message built ->
;                              eax = 0, -2 (a bad chain) or -3 (the buffer too small)
;     ha_tls_key_schemes       rsi = a private key -> rax = HTTPASM_TLS_SCHEME_BIT_* it makes
TM_BOUNDARY         equ 1       ; the message must end its record (a key change, 5.1; or a
                                ; HelloRetryRequest sent: nothing may follow a ClientHello)
TM_CONNECTED        equ 2       ; the handshake completed with this message
TM_AUTHENTICATED    equ 4       ; a post-handshake authentication completed with this message, or a TLS 1.2 client proved its certificate with it
TM_TICKET           equ 8       ; a client's: a NewSessionTicket came, kept in .tickets for the
                                ; TICKET event (whose length is the count .tickets_pending holds)
TM_RENEGOTIATION    equ 16      ; (M3 step 9) a TLS 1.2 renegotiation request refused - a server's
                                ; ClientHello, a client's HelloRequest, after the handshake - its
                                ; warning no_renegotiation queued: NONE's
                                ; HTTPASM_TLS_EVENT_RENEGOTIATION

; httpasm_tls13_connection.auth_state: post-handshake authentication (4.7.2), the server's
TA_NONE             equ 0       ; no request outstanding
TA_CERT             equ 1       ; our CertificateRequest sent: the client's Certificate next
TA_CV               equ 2       ; its CertificateVerify next (a Certificate with certificates came)
TA_FINISHED         equ 3       ; its Finished next
TA_CONTEXT          equ 16      ; the request's context's octets (random: 4.4.2-4.2.1#3); with
                                ; the 11 schemes the message is 51 octets, so its record fits the
                                ; smallest record_size_limit a peer may set (64)

%endif
