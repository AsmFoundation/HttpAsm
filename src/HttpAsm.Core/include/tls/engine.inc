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
TF_UPDATE_OWED      equ 0x1000  ; the peer asked for a KeyUpdate: ours goes before our next data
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
KL_COUNT            equ 6

; The engine's bounds
TE_IGNORED_MAX      equ 32      ; records that bring nothing (change_cipher_spec, empty data,
                                ; KeyUpdate, user_canceled) taken in a row at most: then
                                ; unexpected_message (BoringSSL's bound against such floods)
TE_EARLY_MAX        equ 16384   ; content octets of rejected early data dropped at least (4.3.10's
                                ; "configured max_early_data_size"; BoringSSL's bound), or the
                                ; configuration's max_early_data when larger (4e)
TE_ALERT_RESERVE    equ 64      ; output octets every write but an alert's leaves free, so a
                                ; failure's alert always fits
TE_FRAGMENT         equ 16384   ; the content we put in one record at most (2^14, 5.1)
TE_REQUEST_LENGTH   equ 35      ; our CertificateRequest's octets, header included (tls/sign.asm's
                                ; ha_tls_request: an empty context, 11 signature schemes)
TE_REQUEST_LEGACY_LENGTH equ TE_REQUEST_LENGTH + 6  ; (4f2) ha_tls_request_legacy's: RFC 9963's
                                ; three legacy schemes after the 11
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
;     ha_tls_set_read          rsi = a traffic secret: .read under the suite, TF_READ_KEY
;     ha_tls_set_write         rsi = a traffic secret: .write likewise, TF_WRITE_KEY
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
TM_AUTHENTICATED    equ 4       ; a post-handshake authentication completed with this message
TM_TICKET           equ 8       ; a client's: a NewSessionTicket came, kept in .tickets for the
                                ; TICKET event (whose length is the count .tickets_pending holds)

; httpasm_tls13_connection.auth_state: post-handshake authentication (4.7.2), the server's
TA_NONE             equ 0       ; no request outstanding
TA_CERT             equ 1       ; our CertificateRequest sent: the client's Certificate next
TA_CV               equ 2       ; its CertificateVerify next (a Certificate with certificates came)
TA_FINISHED         equ 3       ; its Finished next
TA_CONTEXT          equ 16      ; the request's context's octets (random: 4.4.2-4.2.1#3); with
                                ; the 11 schemes the message is 51 octets, so its record fits the
                                ; smallest record_size_limit a peer may set (64)

%endif
