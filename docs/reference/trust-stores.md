# Trust stores

Trust stores (M3 step 6b): the certificates a caller trusts as trust anchors - RFC 5280 6.1.1 (d) needs an anchor's name and key; the whole certificate is kept, its extensions at hand for path validation - each read and prepared once when added (the certificate read, its extensions read, its key prepared) and indexed by its subject's canonical form (httpasm\_name\_canonical), so path building asks "which anchors may have issued a certificate of this issuer name" with one hash and one comparison an anchor of that name. The core's functions hold a store in the caller's room; httpasm\_trust\_store\_load and \_load\_system read files into a store they allocate. A store is only added to: adds must not overlap anything, while searches alone may run on any threads at once (each writes only its own query). Certificates and names are public: none of it is constant time.

**In this section:** [`httpasm_trust_anchor`](#httpasm_trust_anchor) · [`httpasm_trust_store`](#httpasm_trust_store) · [`httpasm_trust_query`](#httpasm_trust_query) · [`httpasm_trust_store_room`](#httpasm_trust_store_room) · [`httpasm_trust_store_init`](#httpasm_trust_store_init) · [`httpasm_trust_store_add`](#httpasm_trust_store_add) · [`httpasm_trust_store_add_pem`](#httpasm_trust_store_add_pem) · [`httpasm_trust_store_anchor`](#httpasm_trust_store_anchor) · [`httpasm_trust_store_query`](#httpasm_trust_store_query) · [`httpasm_trust_store_next`](#httpasm_trust_store_next) · [`httpasm_trust_store_load`](#httpasm_trust_store_load) · [`httpasm_trust_store_load_first`](#httpasm_trust_store_load_first) · [`httpasm_trust_store_load_system`](#httpasm_trust_store_load_system) · [`httpasm_trust_store_free`](#httpasm_trust_store_free)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_trust_anchor"></a>

### `httpasm_trust_anchor`

```c
/* One trust anchor (2816 octets), as a store holds it: read-only for callers. */
typedef struct httpasm_trust_anchor {
    uint64_t name_hash;                 /* XXH64 of its subject's canonical form */
    uint32_t next;                      /* the next anchor of its bucket, as its index + 1 (0: none) */
    uint32_t flags;                     /* reserved (0) */
    const uint8_t *der;                 /* its DER: the store's copy */
    size_t der_length;
    uint64_t reserved[4];
    httpasm_certificate certificate;    /* its parts: pointers into der */
    httpasm_x509_extensions extensions; /* its extensions, read (pointers into der) */
    httpasm_public_key key;             /* its subjectPublicKeyInfo, prepared */
    uint64_t reserved2[4];
} httpasm_trust_anchor;
```

<a id="httpasm_trust_store"></a>

### `httpasm_trust_store`

```c
/* A store (64 octets): the room's layout and counts. Its fields are the functions' to keep. */
typedef struct httpasm_trust_store {
    uint8_t *room;                      /* the memory init was given */
    size_t capacity;
    uint32_t *index;                    /* the buckets, at the room's start */
    uint8_t *der;                       /* the DER copies' start, after the index */
    size_t der_used;                    /* the octets they take */
    uint8_t *top;                       /* the anchors' top: they grow down from it */
    uint32_t count;                     /* the anchors held */
    uint32_t buckets;                   /* the index's buckets: a power of two */
    uint32_t skipped;                   /* certificates add_pem has left out (no anchor, TRUSTED CERTIFICATE) */
    uint32_t reserved;
} httpasm_trust_store;
```

<a id="httpasm_trust_query"></a>

### `httpasm_trust_query`

```c
/* A search for the anchors of one subject name (32 octets): httpasm_trust_store_query starts it,
 * httpasm_trust_store_next walks it. */
typedef struct httpasm_trust_query {
    const uint8_t *name;                /* the Name sought, kept by pointer */
    size_t name_length;
    uint64_t hash;                      /* its canonical form's XXH64 */
    uint32_t next;                      /* the next anchor to look at, as index + 1 (0: no more) */
    uint32_t reserved;
} httpasm_trust_query;
```

<a id="httpasm_trust_store_room"></a>

### `httpasm_trust_store_room`

```c
/* The capacity a store needs for `anchors` certificates whose DER takes der_octets in all
 * (2,816 octets an anchor, the DER, the index and alignment); SIZE_MAX when it passes 64 bits.
 * A room of that size holds them, whatever its alignment. */
size_t httpasm_trust_store_room(size_t anchors, size_t der_octets);
```

<a id="httpasm_trust_store_init"></a>

### `httpasm_trust_store_init`

```c
/* An empty store over room[0..capacity) (any alignment: init aligns inside it). The buckets are
 * one per 4 KiB of room (16 to 2^20). Returns 0; -1 when room is NULL, room + capacity wraps, or
 * the capacity does not hold the index (store then all zeros: it holds and finds nothing). The
 * room must outlive the store; nothing is allocated. */
int httpasm_trust_store_init(httpasm_trust_store *store, void *room, size_t capacity);
```

<a id="httpasm_trust_store_add"></a>

### `httpasm_trust_store_add`

```c
/* Adds one certificate's DER as an anchor, copied into the room (der may be anywhere but the
 * room's free part). Returns 1 (added); 0 when a certificate of the same DER is held (nothing
 * changes); -1 when it is no anchor - it does not read as a certificate (httpasm_certificate_read),
 * an extension breaks its syntax (httpasm_certificate_extensions), its key is of no kind this
 * library verifies with (httpasm_public_key_read), or its subject's canonical form passes 8 KiB
 * (64 RDNs, 64 attributes an RDN): nothing kept; -2 when the room does not hold it (2,816 octets
 * and its DER beyond what it holds). An RFC 9925 unsigned certificate is an anchor like any:
 * an anchor's own signature is never checked. */
int httpasm_trust_store_add(httpasm_trust_store *store, const uint8_t *der, size_t length);
```

<a id="httpasm_trust_store_add_pem"></a>

### `httpasm_trust_store_add_pem`

```c
/* Adds every "CERTIFICATE" block of a PEM text (a bundle: /etc/ssl/certs/ca-certificates.crt
 * and its kin). Each block is measured first and only a certificate's decoded, straight into the
 * room, so a private key in the same text never lands there. Certificates that are no anchor
 * (add's -1) and "TRUSTED CERTIFICATE" blocks add to store->skipped (OpenSSL's trust settings
 * follow the certificate in those: taking it without them could trust what they forbid);
 * certificates held already are passed over; blocks of other labels are ignored. Returns the
 * anchors added; -1 when a block is malformed, -2 when the room runs out - either way the store
 * is exactly as it was before the call (all or nothing). */
int64_t httpasm_trust_store_add_pem(httpasm_trust_store *store, const uint8_t *text, size_t length);
```

<a id="httpasm_trust_store_anchor"></a>

### `httpasm_trust_store_anchor`

```c
/* The i-th anchor in the order added, or NULL past the last. */
const httpasm_trust_anchor *httpasm_trust_store_anchor(const httpasm_trust_store *store, size_t i);
```

<a id="httpasm_trust_store_query"></a>

### `httpasm_trust_store_query`

```c
/* Starts a search for the anchors whose subject matches name[0..length) - a Name's DER, a
 * certificate's issuer - by RFC 5280 7.1 (httpasm_name_equal): a name in another string type,
 * case or spacing finds them too. The name is kept by pointer and must outlive the search. A
 * name whose canonical form passes 8 KiB matches no anchor (none is that long) and finds
 * nothing. Returns 0; -1 when name is not a Name (the search then finds nothing). Needs about
 * 20 KiB of stack (the canonical form, httpasm_name_canonical's own; a page at a time). */
int httpasm_trust_store_query(const httpasm_trust_store *store, httpasm_trust_query *query,
                              const uint8_t *name, size_t length);
```

<a id="httpasm_trust_store_next"></a>

### `httpasm_trust_store_next`

```c
/* The search's next anchor whose subject matches its name, or NULL when there is no more (a
 * hash collision never answers: every candidate of the hash is compared - by its octets, the
 * same octets being the same Name, else by httpasm_name_equal). */
const httpasm_trust_anchor *httpasm_trust_store_next(const httpasm_trust_store *store,
                                                     httpasm_trust_query *query);
```

<a id="httpasm_trust_store_load"></a>

### `httpasm_trust_store_load`

```c
/* A store of every certificate in the PEM files and directories named (a directory: each entry
 * not starting with '.' read as a file; an entry that does not read, or whose PEM is malformed,
 * is left out, and so is one that is no regular file - a pipe would hold the call until somebody writes - or
 * has more than 64 MiB; a link to another entry of the directory is passed over, for that one is read
 * itself), allocated to fit them exactly (one malloc: httpasm_trust_store_free it). A
 * named file that does not read (-3) or whose PEM is malformed (-1), or a named directory that
 * does not open (-3), fails the load. Returns the store, or NULL with *error (when error is not
 * NULL) the reason: -1, -3, or -5 (memory, or more than 64 MiB of text). *error is 0 on success;
 * store->count and store->skipped say what it took and left out. */
httpasm_trust_store *httpasm_trust_store_load(const char *const *paths, size_t count, int *error);
```

<a id="httpasm_trust_store_load_first"></a>

### `httpasm_trust_store_load_first`

```c
/* A system's way of finding its trust, over the lists given: a file and directories, which count both
 * (M5's client, C5: as they do for the system's other programs, OpenSSL's, .NET's and Go's).
 *   - The file is the first of files that reads. Where SSL_CERT_FILE is set it is the one that it names instead.
 *   - The directories are all of dirs. Where SSL_CERT_DIR is set they are those that it names instead (':'-separated).
 *   - A variable that is set takes the place of its half whatever it names: one that is set to nothing ("") names no file, or
 *     no directory. What it names and does not read counts for nothing. The other half goes on counting, a file of files too that
 *     lies in one of dirs, as Debian's bundle does. Both are read with secure_getenv: a setuid or setgid program ignores them.
 *   - Only regular files are read, by whatever name, links followed.
 *   - A file found whose PEM is malformed fails the load (-1: a damaged bundle trusts nothing); a directory's is left out.
 *   - Where all of this holds no anchor the answer is NULL and -3, never an empty store: a program would hear of every server that
 *     it is not trusted, and of nothing that says why.
 * Returns as httpasm_trust_store_load does. For a platform whose places differ from the distributions'
 * (httpasm_trust_store_load_system's lists), or an application's own first.
 * Footgun: neither variable takes the public roots away by itself. SSL_CERT_FILE with a private root adds it to those of the directories, the
 * public ones on Debian; SSL_CERT_DIR adds to those of the bundle. A program that is to trust one root alone loads that one
 * (httpasm_trust_store_load), or sets both variables. */
httpasm_trust_store *httpasm_trust_store_load_first(const char *const *files, size_t file_count,
                                                    const char *const *dirs, size_t dir_count,
                                                    int *error);
```

<a id="httpasm_trust_store_load_system"></a>

### `httpasm_trust_store_load_system`

```c
/* The system's trust anchors: httpasm_trust_store_load_first over the distributions' bundles, in
 * Go's order - /etc/ssl/certs/ca-certificates.crt (Debian, Ubuntu, Arch, Gentoo),
 * /etc/pki/tls/certs/ca-bundle.crt (Fedora, RHEL 6), /etc/ssl/ca-bundle.pem (openSUSE),
 * /etc/pki/tls/cacert.pem (OpenELEC), /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (CentOS,
 * RHEL 7), /etc/ssl/cert.pem (Alpine) - and their directories, /etc/ssl/certs and
 * /etc/pki/tls/certs, where a root may lie beside the bundle, as a container's mount leaves it: so SSL_CERT_FILE and
 * SSL_CERT_DIR choose instead when set. Footgun: it
 * reads the files on every call, some hundreds on a Debian - load once, keep the store (searches are safe on any threads at
 * once). */
httpasm_trust_store *httpasm_trust_store_load_system(int *error);
```

<a id="httpasm_trust_store_free"></a>

### `httpasm_trust_store_free`

```c
/* Frees a store httpasm_trust_store_load, _load_first or _load_system made; NULL does nothing.
 * Footgun: never a store the caller init'ed over its own room. */
void httpasm_trust_store_free(httpasm_trust_store *store);
```
