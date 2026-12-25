# Validating certificates

A TLS configuration with a trust store makes the engine validate the peer's chain during the handshake: the
server's on a client, a client's certificate on a server. Without one, the engine proves only that the peer holds
its leaf's key; deciding whether to trust the chain is then the program's.

## A trust store

| To trust | Call |
|---|---|
| The system's anchors | `httpasm_trust_store_load_system(&error)` - the distribution's bundle and what lies beside it in `/etc/ssl/certs`; `SSL_CERT_FILE` names another file, `SSL_CERT_DIR` other folders |
| Files or directories of your own | `httpasm_trust_store_load(paths, count, &error)` |
| Certificates in memory | `httpasm_trust_store_init` over a room `httpasm_trust_store_room` sized, then `_add` or `_add_pem` |

Load once and keep the store: `_load_system` reads the files on every call. A store is read by any number of threads
at once; additions must not overlap anything.

## On a client

```c
config.trust = store;               /* the anchors */
config.time = httpasm_tls_time;     /* validation needs the clock */
```

and a server name at the connect (`options.server_name`, or `httpasm_client_connect_quic`'s `server_name`): the end
entity must name it - by subjectAltName, never the common name - before any path is searched. When the client was asked
to reach an address, or a name other than the one it sends, give that as `options.identity`, in the form
`httpasm_identity_host` takes (a URI's host as written).

## On a server

A configuration that asks for client certificates (`HTTPASM_TLS_CLIENT_AUTH_REQUEST` or `_REQUIRE`) and holds a
store validates the client's chain for the clientAuth purpose. A server checks no name: which client it is, is the
program's to decide from the validated chain (`httpasm_tls13_peer_certificates`).

## Revocation

| To judge revocation by | Set |
|---|---|
| CRLs you hold | `config.crls`: a CRL store (`httpasm_crl_store_load`, or one built in your room) |
| The peer's stapled OCSP responses | `HTTPASM_TLS_STATUS_REQUEST` in the flags |
| Only the end entity | `HTTPASM_REVOCATION_END_ENTITY` in `config.revocation` |
| Undetermined status as a pass | `HTTPASM_REVOCATION_SOFT` |

**Footgun:** a server staples its leaf's response alone. With the default - every certificate judged, hard - and no CRLs
for the CAs, every handshake ends certificate_unknown. Judge the end entity alone, or hold the CAs' CRLs.

## Fetching what is missing

Online verification fetches what a chain's verdict lacks - an OCSP response, a CRL, a missing intermediate - over http,
caching what it fetched for every verification on its object:

```c
httpasm_online *online = httpasm_online_create(&options, &error);
config.verify = httpasm_online_verify;      /* in place of the engine's own search */
config.verify_context = online;
config.verify_room = httpasm_online_work(chain_max);  /* its work room, counted in each connection's memory */
```

**It blocks while it fetches,** so an event loop's thread uses `HTTPASM_ONLINE_CACHED` (the cache alone). Fetches connect
only to globally reachable addresses unless the options open more, because the certificate - which anyone can write -
chooses the URI. See [Fetching and online verification](../architecture/certificates/online.md).

## Certificate Transparency

`config.ct_logs` (with a policy, or Chrome's and Apple's numbers by default) makes the engine judge the peer's SCTs once
its path is valid. `HTTPASM_TLS_CT_SOFT` records a non-compliant chain instead of refusing it - for measuring before
enforcing. No log list is built in: load Chrome's or Apple's.

## When a chain fails

The handshake ends with the alert for the first check that failed: `bad_certificate` (a name that is not the server's,
a broken rule, a refused algorithm such as SHA-1), `unknown_ca` (no path to an anchor), `certificate_expired`,
`certificate_revoked`, `unsupported_certificate`, `certificate_unknown` (status undetermined). A client's connect returns
`-(HTTPASM_ERROR_TLS_ALERT + alert)`.

## On its own

`httpasm_chain_verify` validates a chain without TLS - from a certificate list as TLS sends it, against a store, at a
time, for a purpose - and `httpasm_identity_dns`, `_ip` and `_host` check an end entity's names against a reference
identity. See [Certificates](../architecture/certificates/index.md).
