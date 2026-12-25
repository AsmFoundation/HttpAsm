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
| `httpasm_trust_store_load_first` | the first of a list of bundles, else of directories, as `SSL_CERT_FILE` and `SSL_CERT_DIR` allow |
| `httpasm_trust_store_load_system` | the system's trust: the distributions' bundles in Go's order - Debian and Ubuntu's `/etc/ssl/certs/ca-certificates.crt`, Fedora's, openSUSE's, CentOS's, Alpine's - and their directories |

- **`SSL_CERT_FILE` and `SSL_CERT_DIR` choose** when set, read with `secure_getenv`, so a setuid program
  ignores them: the first names the file that is read in the place of the bundles, the second folders that are read
  besides.
- **Footgun:** where a file was read and `SSL_CERT_DIR` is not set, no folder is. A root put beside the bundle, as a
  file in `/etc/ssl/certs`, is trusted by OpenSSL (under its hash's name), Go and .NET, and not here until
  the bundle is made anew (`update-ca-certificates`) or `SSL_CERT_DIR` names the folder.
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
