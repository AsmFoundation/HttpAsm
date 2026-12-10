# TLS: the engines' validation

The engines' validation (M3 step 6f): a configuration with a trust store (.trust) makes the engine judge the peer's certificate chain itself, as the handshake goes - the caller's decision of M2 becomes the library's. When the peer's Certificate comes (before its CertificateVerify, as OpenSSL, BoringSSL and Go judge it), a client first holds its end entity (the list's first certificate, the first of every path) to the connection's reference identity (RFC 9525: httpasm\_identity\_dns or \_ip - the options' identity, else its server\_name; with ECH rejected, the offered config's public\_name, RFC 9849 6.1.7, before ech\_required) - (6g) before any path is searched, as OpenSSL's verify\_chain checks the host before the signatures and Go's Verify before it builds a chain, so a chain for another name costs one certificate's read. Then the certificate\_list - the end entity first, the rest in any order, extraneous certificates among them - goes to httpasm\_chain\_verify: a path to one of the store's anchors, valid by RFC 5280 6.1 at the configuration's clock's time, for the purpose of the peer's role (a server's chain: id-kp-serverAuth; a client's: id-kp-clientAuth), under the configuration's verify\_flags and policies, (7a) each certificate's revocation judged by the configuration's crls when it has a store (its revocation flags: the end entity alone, soft) and (7c) by the OCSP responses the peer stapled when the configuration asked for them (HTTPASM\_TLS\_STATUS\_REQUEST: a client's ClientHello offers status\_request, a server's CertificateRequests carry it empty) - each CertificateEntry's status\_request a CertificateStatus (RFC 6066 8, in the entry of the certificate it is about: RFC 9846 4.5.1.1) whose response is evidence for the certificate its CertID names, judged by 7b's rules before the CRLs (an authorized responder, fresh at the clock's time, the newest word; a CRL's listing still revokes after a good); the path's end entity's keyUsage, when present, must allow digitalSignature (RFC 9846 4.5.1.2: TLS 1.3 authenticates by its CertificateVerify). A server checks no identity: which client it is, is the application's to decide from the validated chain. A chain that fails ends the handshake with the alert for its reason (RFC 9846 6.2) - the first check that fails gives it: a chain for another name is bad\_certificate whatever else is wrong with it: unknown\_ca               no path to an anchor (HTTPASM\_PATH\_ERROR\_UNTRUSTED), or none within a path's bound (LENGTH) certificate\_expired      a certificate of the path outside its validity at the time (EXPIRED, NOT\_YET\_VALID: 6.2's "expired or is not currently valid") unsupported\_certificate  a CA key the library does not take (KEY), a critical extension it does not process (CRITICAL), a name form a constraint names that it cannot check (NAME\_FORM), an extKeyUsage without the role's purpose (PURPOSE), an end entity's keyUsage without digitalSignature bad\_certificate          a certificate that does not read or verify, or breaks a rule of the path (MALFORMED, UNSIGNED, SIGNATURE, ISSUER, NOT\_CA, PATH\_LENGTH, KEY\_USAGE, NAME, POLICY, DUPLICATE) or, under HTTPASM\_PATH\_STRICT in verify\_flags, of RFC 5280's profile (PROFILE), a signature under an algorithm the library does not verify (ALGORITHM: RFC 9846 4.5.1.3-4 names bad\_certificate for MD5's and SHA-1's) - and an end entity that does not name the reference identity (RFC 9525 6.6: "a bad certificate error"), or whose extensions do not read when its name is sought certificate\_revoked      (7a) a certificate of the path an authentic CRL lists, or (7c) an authentic stapled response says revoked (REVOKED; a hold too) certificate\_unknown      a list longer than chain\_max, a search past its bounds (WORK), or (7a) a certificate whose status no CRL of the store nor (7c) stapled response determined (REVOCATION\_UNKNOWN: 6.2's "some other issue ... rendering it unacceptable"; not under HTTPASM\_REVOCATION\_SOFT) - the end entity's with a staple of its own aside: bad\_certificate\_status\_response  (7c, RFC 6066 8) the end entity stapled a response and its status, judged, was not that response's word: the response unknown, stale, not yet valid, from no authorized responder, about another certificate, signed wrongly, or outweighed (a status a CRL determined instead). An end entity nobody judges (not asked by the revocation flags, exempt by RFC 9608 4's noRevAvail, or trusted as itself: an anchor is trusted as given, its revocation the store's) leaves its staple unjudged, whatever it says; a CA's staple that fails is certificate\_unknown's, not this alert's certificate\_unknown      (8b) a valid path's end entity whose SCTs do not comply with the CT policy (RFC 6962 3: "TLS clients MUST reject certificates that do not have a valid SCT"; not under HTTPASM\_TLS\_CT\_SOFT) internal\_error           the clock not readable then (8b) Certificate Transparency: with ct\_logs, once the path is valid (and its staple satisfactory) the engine judges the end entity's SCTs from RFC 6962 3.3's three sources - the certificate's own extension, the signed\_certificate\_timestamp extension of its CertificateEntry (a client's ClientHello offers it, a server's CertificateRequests carry it empty: an entry may carry one only when asked, unsupported\_extension otherwise; the leaf's alone is read) and the single response about it in the OCSP response stapled with it (its SCT list extension, found by the certificate's serial and its issuer key's hash; the SCTs are the logs' word, which httpasm\_ct\_check verifies, whatever the response's own standing) - by httpasm\_ct\_check against ct\_logs and ct\_policy at the clock's time, the precertificate's issuer key the path's (the certificate that issued the end entity, received or the anchor). A chain that does not comply ends the handshake certificate\_unknown (above), unless HTTPASM\_TLS\_CT\_SOFT; either way httpasm\_tls13\_peer\_ct gives the verdict and each SCT's. Resumption carries a compliant verdict over (HTTPASM\_TLS\_TICKET\_CT): a client with ct\_logs offers only a session whose server's SCTs the engine judged compliant (init's -2 otherwise), a server with ct\_logs takes a ticket with a client certificate behind it only so. Footgun: under HTTPASM\_TLS\_CT\_SOFT a session or ticket whose SCTs did not comply resumes under no configuration with ct\_logs - its next handshake is full, and judged anew. A peer that stapled nothing when asked (RFC 6066 8 lets a server send none) is judged by the CRLs alone. Footgun: must-staple (RFC 7633's TLS Feature extension) is not read - a client that wants every server's status known sets HTTPASM\_REVOCATION\_END\_ENTITY without \_SOFT (a staple or a covering CRL then required: certificate\_unknown otherwise). httpasm\_tls13\_peer\_certificates' list keeps the staples as they came (each entry's status\_request); the result's path.ocsp names the response whose word the end entity's status took - the staples numbered from 0 in the order their entries came (the leaf's, when it stapled one, is 0), -1 for none, -2 when the end entity's status was not judged. An empty client Certificate (a server's REQUEST) is not validated: the client declined, as without a store. Resumption carries a validation over: a validating client offers only a session whose full handshake the engine validated, for the same reference identity (init's -2 otherwise); a validating server takes a ticket with a client certificate behind it only when the engine validated that chain (HTTPASM\_TLS\_TICKET\_VERIFIED). CONNECTED's flags - and AUTHENTICATED's, after a post-handshake exchange - carry HTTPASM\_TLS\_EVENT\_VERIFIED when the peer's chain was validated. The room: a connection validates in its own memory - with a store, the configuration's memory grows by 464 + 32 chain\_max + httpasm\_chain\_work(chain\_max) octets rounded up to 64 (101,888 at HTTPASM\_TLS\_CHAIN\_DEFAULT; 146,432 at HTTPASM\_CHAIN\_MAX) - verify\_room in place of httpasm\_chain\_work(chain\_max) when that is larger: nothing is allocated, and no validation can fail for want of memory. The time is the clock's, in seconds. The search (7d3): a configuration's verify, when set, searches in httpasm\_chain\_verify's place - the same arguments (the trust store, the received list and its staples, the options: the clock's time, the role's purpose, the flags, the policies, the revocation block) with verify\_context first, and the work room it asked for (verify\_room). httpasm\_online\_verify with an online object (and verify\_room httpasm\_online\_work(chain\_max)) has the engine fetch what its verdict lacks: the peer's chain's OCSP responses, CRLs and missing issuers - the end entity's own staple, when the peer sent one, keeping its word over the cache's newer response for it (RFC 6066 8's check stays the staple's: httpasm\_chain\_verify\_online). Its answer is judged as httpasm\_chain\_verify's - any but 0 and -1 (a -2 among them), or a -1 without an error this section's table knows, is internal\_error - and after its 0 the engine reads the end entity's keyUsage itself: nothing in the search's room is read. Footgun: it runs inside httpasm\_tls13\_receive - a search that fetches blocks the connection's caller for the network's time (an event loop's online object is HTTPASM\_ONLINE\_CACHED, its cache filled elsewhere: by a thread of its own verifying the same chains) - and on the caller's stack, under the engine's frames: a server receiving a client's flight whose chain httpasm\_online\_verify judges, both CRLs fetched and added, measured 24,544 octets (tests/native/stack); about 31 KiB with a long issuer name's canonical form in the trust store's query. Footgun: a search may add certificates to the list (the online verification's caIssuers): httpasm\_tls13\_peer\_verified's order then names indices past the peer's count - certificates the hook found, in its work room (the connection's), not in httpasm\_tls13\_peer\_certificates' list. A configuration the SNI callback switches to (4f) must not ask more verify\_room than the started one's. Footgun: a store validates whatever it holds - the system's bundle trusts every public CA for every name; a client talking to its own servers trusts its own anchors alone. The store, its anchors and the policies must stay as they are while connections run. Footgun: a ticket records THAT the client's chain was validated, not under which store, flags or policies (as a session does in other libraries): server configurations that share ticket keys or a ticket store must share their validation too, or a client one of them validated resumes on another that would have refused it. A client's session binds the reference identity, not the store: a client keeps the sessions of one validating configuration for that configuration.

**In this section:** [`httpasm_tls13_peer_verified`](#httpasm_tls13_peer_verified) · [`httpasm_tls13_peer_ct`](#httpasm_tls13_peer_ct) · [`httpasm_tls13_peer_delegated`](#httpasm_tls13_peer_delegated) · [`httpasm_tls13_compression`](#httpasm_tls13_compression) · [`httpasm_tls13_session_save`](#httpasm_tls13_session_save) · [`httpasm_tls13_resumed`](#httpasm_tls13_resumed) · [`httpasm_tls13_server_name`](#httpasm_tls13_server_name) · [`httpasm_tls13_alpn`](#httpasm_tls13_alpn) · [`httpasm_tls13_ech`](#httpasm_tls13_ech) · [`httpasm_tls13_exporter`](#httpasm_tls13_exporter) · [`httpasm_tls13_wipe`](#httpasm_tls13_wipe)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* chain_max's default: the certificates a peer's certificate_list may hold to be validated
 * (servers send 2 to 5; BetterTLS's path building cases send up to 36: HTTPASM_CHAIN_MAX). */
#define HTTPASM_TLS_CHAIN_DEFAULT 16
```

```c
/* (7d3) verify_room's most: 16 MiB (the online verification's for 64 certificates is about 260 KiB;
 * the bound keeps every connection's memory sum far from a carry). */
#define HTTPASM_TLS_VERIFY_ROOM_MAX (1u << 24)
```

<a id="httpasm_tls13_peer_verified"></a>

### `httpasm_tls13_peer_verified`

```c
/* Whether the engine validated the peer's chain (6f): 0 when it has not (no trust store, a
 * client that declined, no Certificate yet, a validation that failed); 1 when this connection's
 * handshake - or, on a server, its last post-handshake authentication - validated it, *result
 * (when result is not NULL) then its httpasm_chain_result: the path as received indices from the
 * end entity up, the anchor, the policy set - valid until the connection is wiped or validates
 * again; 2 when it resumed a session (a client) or ticket (a server) whose full handshake the
 * engine validated - *result zeroed: no path was built here. */
int httpasm_tls13_peer_verified(const httpasm_tls13_connection *c, httpasm_chain_result *result);
```

<a id="httpasm_tls13_peer_ct"></a>

### `httpasm_tls13_peer_ct`

```c
/* (8b) The Certificate Transparency verdict on the peer's chain: 0 when none was made (no
 * ct_logs, no validation yet, one that failed before the SCTs were judged, or - a server's - a
 * post-handshake answer that declined); 1 when this connection's last validation judged them,
 * *result (when result is not NULL) httpasm_ct_check's - compliant or not: without
 * HTTPASM_TLS_CT_SOFT a chain that did not comply ended the handshake, so a connected one
 * complied; 2 when the connection resumed a session (a client) or ticket (a server) whose SCTs the
 * engine judged compliant (HTTPASM_TLS_TICKET_CT: a configuration with ct_logs resumes only such),
 * *result zeroed: nothing was judged here, and a session keeps no verdict's detail. A leaf: no
 * stack to speak of. */
int httpasm_tls13_peer_ct(const httpasm_tls13_connection *c, httpasm_ct_result *result);
```

<a id="httpasm_tls13_peer_delegated"></a>

### `httpasm_tls13_peer_delegated`

```c
/* The delegated credential the peer authenticated with (4f3, RFC 9345: its CertificateVerify was
 * made by the credential's key, which its leaf's key had signed, both checked): *dc = the
 * DelegatedCredential's octets, inside the chain httpasm_tls13_peer_certificates reports (dc may
 * be NULL), their count returned; 0 and *dc = NULL when the peer's leaf carried none. Trusting
 * the leaf's chain remains the caller's, as without a credential. */
size_t httpasm_tls13_peer_delegated(const httpasm_tls13_connection *c, const uint8_t **dc);
```

<a id="httpasm_tls13_compression"></a>

### `httpasm_tls13_compression`

```c
/* Certificate compression (4g, RFC 8879) as it went: *sent = the CertificateCompressionAlgorithm
 * (1 zlib, 2 brotli, 3 zstd) our last Certificate went in, 0 when none was sent or it went as it
 * is; *received = the peer's last one's, 0 when none came or it came as it is (either pointer
 * may be NULL). Returns HTTPASM_TLS_COMPRESS_* of the peer's compress_certificate - what it
 * takes: a server's, the ClientHello's; a client's, the last CertificateRequest's (0: none, or
 * none of the three). A peer's compressed chain is httpasm_tls13_peer_certificates' as if it had
 * come as it is. */
uint32_t httpasm_tls13_compression(const httpasm_tls13_connection *c, uint32_t *sent, uint32_t *received);
```

<a id="httpasm_tls13_session_save"></a>

### `httpasm_tls13_session_save`

```c
/* A client's session (4e) from the index-th ticket the last TICKET event reported (event.length
 * of them; valid until the next httpasm_tls13_receive, and only while the input that call was
 * given stays as it was: a ticket's octets may lie there): HTTPASM_TLS_SESSION_HEADER octets (the
 * suite, the ticket's lifetime, age_add and 0-RTT allowance, when it came, its PSK, the server
 * leaf certificate's SHA-256, when the full handshake behind it authenticated the server, and -
 * 6f - whether the engine validated that server's chain and the hash of the reference identity it
 * held it to, and - 8b - whether it judged that chain's SCTs compliant, here or behind the session
 * this connection resumed) then the ticket, into out[0..capacity), for httpasm_tls13_client_init
 * to resume with. (M3 step 9) A TLS 1.2 connection's session is the one its NewSessionTicket made,
 * index 0 after a CONNECTED event with HTTPASM_TLS_EVENT_SESSION (until the next receive call):
 * HTTPASM_TLS_TICKET_TLS12 in its flags, its PSK the 48-octet master secret, no 0-RTT, a
 * ticket_lifetime_hint of 0 ("unspecified", RFC 5077 3.3) kept as seven days. Returns its octets;
 * 0 when there is no such ticket (index past the count, no TICKET event - or SESSION flag - since
 * the last call, a server connection); or minus the octets it needs when capacity is too small
 * (nothing written). Footgun: the session holds the PSK, a secret - keep it as you keep keys, use
 * each ticket once where you can (RFC 9846 C.4), and wipe it. Footgun (M3 step 9d): a session
 * saved from a connection that later ends in a fatal alert - httpasm_tls13_receive's -1, our
 * alert or the peer's - must be dropped: a TLS 1.2 connection so ended "MUST NOT be resumed"
 * (RFC 5246 7.2, 7.2.2), and a TLS 1.3 one's ticket PSKs "SHOULD be discarded" (RFC 9846 6).
 * The engine forgets its own copy at the failure; the caller's is the caller's to drop
 * (httpasm_client_session's client does). A close without an alert keeps it (RFC 5246 7.2.1). */
int64_t httpasm_tls13_session_save(const httpasm_tls13_connection *c, size_t index, uint8_t *out,
                                   size_t capacity);
```

<a id="httpasm_tls13_resumed"></a>

### `httpasm_tls13_resumed`

```c
/* Whether the handshake resumed a session (4e): -1 before the ServerHello settled it, or after a
 * failure; 0 for a full handshake; 1 resumed with no certificate behind the PSK (a server's ticket
 * from a client that did not authenticate); 2 resumed, leaf (NULL allowed) then the SHA-256 of
 * the peer's leaf certificate the session carried - for a client the server's (judge it again
 * without a trust store: the chain is not sent again; with one, 6f, the engine resumed only a
 * session it validated, for this connection's reference identity: httpasm_tls13_peer_verified
 * answers 2), for a server the client's. A resumed connection has no peer chain
 * (httpasm_tls13_peer_certificates answers -1). */
int httpasm_tls13_resumed(const httpasm_tls13_connection *c, uint8_t leaf[32]);
```

<a id="httpasm_tls13_server_name"></a>

### `httpasm_tls13_server_name`

```c
/* The server_name of the connection's ClientHello (4f): a server's, as the client sent it (a
 * resumption's own: RFC 9846 4.7.1-6), or a client's, the one it offered - in *name (NULL
 * allowed; NULL when none), not NUL-terminated, valid until the connection is wiped. Returns its
 * octets, 0 when there is none (no server_name, or no ClientHello yet). An HTTP server compares it
 * with the request's authority (RFC 9110 7.4: a request for another origin is misdirected). */
size_t httpasm_tls13_server_name(const httpasm_tls13_connection *c, const uint8_t **name);
```

<a id="httpasm_tls13_alpn"></a>

### `httpasm_tls13_alpn`

```c
/* The application protocol the handshake negotiated (4f, RFC 7301: definitive for the connection,
 * 3.2) in *name (NULL allowed; NULL when none), not NUL-terminated, inside the configuration's own
 * list (valid while the configuration is). Returns its octets, 0 when none was negotiated or not
 * yet (a server's is chosen from the ClientHello, a client's arrives in EncryptedExtensions). */
size_t httpasm_tls13_alpn(const httpasm_tls13_connection *c, const uint8_t **name);
```

<a id="httpasm_tls13_ech"></a>

### `httpasm_tls13_ech`

```c
/* The connection's Encrypted Client Hello (4f5, RFC 9849): -1 while undecided (a client before the
 * server's first answer; after a failure that came first), HTTPASM_TLS_ECH_NONE (not offered, or
 * GREASE), _ACCEPTED (the inner hello answered: its server name and protocols hold), _REJECTED
 * (the outer answered). A rejected client's connection fails with ech_required
 * (HTTPASM_TLS_ALERT_ECH_REQUIRED, ours) once the server's Finished verified and the client's
 * own flight went (an empty Certificate when asked, its Finished: 6.1.7); *retry = the
 * server's ECHConfigList (retry configs; NULL and 0 when it sent none: ECH securely disabled,
 * 6.1.6 - and when the handshake failed before the server's Finished verified: 6.1.6-1 forbids
 * using a failed handshake's), valid until the connection is wiped. Footgun: retry configs are the client-facing
 * server's word only once the caller verified that server's certificate chain for the offered
 * config's public_name (6.1.7: the engine checks the handshake, not the chain); use them for one
 * new connection, and do not take retry configs from a connection made with retry configs (6.1.6).
 * A server reports _ACCEPTED, _REJECTED (an outer hello it could not open: retry configs sent) or
 * _NONE. retry and length may be NULL. */
int httpasm_tls13_ech(const httpasm_tls13_connection *c, const uint8_t **retry, size_t *length);
```

<a id="httpasm_tls13_exporter"></a>

### `httpasm_tls13_exporter`

```c
/* TLS-Exporter(label, context, length) (RFC 9846 7.5) of a connection, from its own
 * exporter_master_secret, into out[0..length): both sides of a connection export the same octets
 * for a label and context (channel bindings, RFC 9266's "tls-exporter"; keys for a protocol
 * over the connection). Once the handshake completed and until the connection fails (a failed
 * connection forgets the secret, RFC 9846 6); no context (NULL, 0) and an empty one give the
 * same value; no early exporter is offered (0-RTT's would be replayable: F.5.1). Returns 0, or
 * -1 before the handshake completed, after a failure, for a label of 0 or more than 249
 * octets, a length past 255 Hash.length octets, or (M3 step 9) on a TLS 1.2 connection (RFC
 * 5705's exporter is not implemented) - nothing written then. */
int httpasm_tls13_exporter(const httpasm_tls13_connection *c, const uint8_t *label, size_t label_length,
                           const uint8_t *context, size_t context_length, uint8_t *out, size_t length);
```

<a id="httpasm_tls13_wipe"></a>

### `httpasm_tls13_wipe`

```c
/* Zeroes the connection (its secrets and keys) and its spans' octets. */
void httpasm_tls13_wipe(httpasm_tls13_connection *c);
```
