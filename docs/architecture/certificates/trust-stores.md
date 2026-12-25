# Trust stores

A trust store holds the certificates a caller trusts as anchors. RFC 5280 6.1.1 (d) needs only an anchor's name
and key; HttpAsm keeps the whole certificate, so its extensions are at hand for path validation.

## How a store works

- **Each anchor is read and prepared once,** when added: the certificate read, its extensions read, its key
  prepared.
- **Anchors are indexed by their subject's canonical form** (see [X.509](x509.md)), hashed with XXH64, so path
  building asks "which anchors may have issued a certificate of this issuer name" with one hash and one
  comparison per anchor of that name.
- **A store is only added to.** Additions must not overlap anything; searches alone may run on any threads at
  once, each writing only its own query.

## Making one

| Call | Store |
|---|---|
| `httpasm_trust_store_init`, `_add`, `_add_pem` | in the caller's room (`httpasm_trust_store_room` sizes it) |
| `httpasm_trust_store_load` | the PEM files and directories named, in memory the library allocates to fit them exactly |
| `httpasm_trust_store_load_first` | the first of a list of bundles that reads, and a list of directories, but for what `SSL_CERT_FILE` and `SSL_CERT_DIR` put in their place |
| `httpasm_trust_store_load_system` | the system's trust: the distributions' bundles in Go's order - Debian and Ubuntu's `/etc/ssl/certs/ca-certificates.crt`, Fedora's, openSUSE's, CentOS's, Alpine's - and their directories |

- **The system's trust is a file and directories, and both count,** as they do for OpenSSL, .NET and Go: a container's mount puts a root beside
  the bundle, not into it. `SSL_CERT_FILE` names another file and `SSL_CERT_DIR` other directories, each in the place of its own half
  whatever it names; one that is set to nothing names none. Both are read with `secure_getenv`, so a setuid program ignores them.
- **Neither variable takes the other half away.** Debian's bundle is a file of `/etc/ssl/certs`, and goes on counting where `SSL_CERT_DIR` names
  another directory, as it does for Go. For OpenSSL and .NET it does so wherever OpenSSL's own `cert.pem` leads to the bundle: on Debian 12 and 13,
  Ubuntu 24.04, Alpine 3.22, Fedora 42 and Rocky Linux 9, but not on Ubuntu 22.04 or openSUSE Leap 15.6. Roots of one's own and no other are what
  both variables together say, or `httpasm_trust_store_load`.
- **Nothing in a directory holds a load up or fails it:** a pipe, a device, a file past 64 MiB and one whose PEM is malformed are left out. A link to
  another file of the same directory is passed over, since that one is read itself: Debian's has every root by its name and by its hash's.
- **No root at all is an error (-3),** never an empty store: with one a program hears `unknown_ca` of every server, and nothing that says why.
- **A damaged bundle trusts nothing:** a file whose PEM is malformed fails the load.
- **Footgun:** `_load_system` reads the files on every call. Load once and keep the store.
- **Footgun:** `httpasm_trust_store_free` frees only a store the library loaded, never one built in the
  caller's room.

## Anchor constraints

By default an anchor's own certificate is held to what it says: its validity, its basicConstraints (a CA, whose
pathLenConstraint counts), keyUsage, name constraints and extKeyUsage - RFC 5937's trust anchor constraints, as
OpenSSL, Go, BoringSSL and Windows apply them. `HTTPASM_PATH_ANCHOR_AS_GIVEN` reads RFC 5280 to the letter
instead: the anchor is a name and a key.

## Proven by

The registry's rows of RFC 5280 6.1.1, the trust-store fuzzer, and twenty public servers' chains validated
against Ubuntu's 112 roots.
