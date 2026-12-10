# Encrypted Client Hello

ECH (RFC 9849) hides what a ClientHello says - the server name, the protocols, the session - from everyone but
the server. The client encrypts its real hello (the inner one) to a key the server published in an ECHConfig
(in DNS, RFC 9848) and sends it inside an outer hello that names only the server's public name.

## The server

A server configuration holds up to 16 ECH keys - each an ECHConfig and its private key - and the retry configs
to send when ECH is not accepted. HttpAsm's server plays both of RFC 9849's roles at once (shared mode):

- **It holds the key:** it opens the inner hello and answers it, confirming the acceptance in its ServerHello's
  random.
- **It cannot open it** (an unknown config, a failed decryption): it answers the outer hello and sends its current
  ECHConfigs back as retry configs, for the client's next connection.

`httpasm_tls_ech_config_make` builds an ECHConfig from its parameters. Every HPKE suite HttpAsm has serves,
RFC 9849 9's mandatory one - DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM - included (see
[FFDHE and HPKE](../crypto/ffdhe-and-hpke.md)).

## The client

A client configuration with `HTTPASM_TLS_CLIENT_ECH` offers the first usable config of the list it is given
(version 0xfe0d, a KEM and suite HttpAsm has, a valid public name, no mandatory extension). The hello it builds
is the inner one; what goes out is the outer, sealed to the config's key.

- **With no usable config** - or with `HTTPASM_TLS_GREASE_ECH` and none at all - it sends a GREASE
  encrypted_client_hello (RFC 9849 6.2): random contents no server opens, so connections without ECH look like
  those with it.
- **When the server rejects ECH,** the client completes the outer handshake, then fails with ech_required, its
  retry configs held for the caller (`httpasm_tls13_ech`).
- **ECH is TLS 1.3's:** a client offering it offers no TLS 1.2, and no TLS 1.2 session.

## Proven by

The registry's rows of RFC 9849 and RFC 9180, the ECH fuzzer, BoGo's ECH cases, and Go's crypto/tls as the peer
both ways (`tests/interop/echpeer`).
