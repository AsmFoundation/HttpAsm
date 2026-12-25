# Cookies

Cookies (M5's client, C5): RFC 6265 as a user agent does it. The grammar (httpasm\_cookie\_\*) reads, allocates nothing and keeps nothing; a store (httpasm\_cookies\_\*) takes each Set-Cookie value that comes and says which Cookie value goes with a request, for any number of threads at once. Every time is the caller's: ms since 1970-01-01T00:00:00Z.

**In this section:** [`httpasm_cookie_flags`](#httpasm_cookie_flags) · [`httpasm_cookie`](#httpasm_cookie) · [`httpasm_set_cookie_answer`](#httpasm_set_cookie_answer) · [`httpasm_cookie_read`](#httpasm_cookie_read) · [`httpasm_cookie_date`](#httpasm_cookie_date) · [`httpasm_cookie_domain_match`](#httpasm_cookie_domain_match) · [`httpasm_cookie_path_match`](#httpasm_cookie_path_match) · [`httpasm_cookie_default_path`](#httpasm_cookie_default_path) · [`httpasm_cookie_request`](#httpasm_cookie_request) · [`httpasm_public_suffix_fn`](#httpasm_public_suffix_fn) · [`httpasm_cookies_options`](#httpasm_cookies_options) · [`httpasm_cookies`](#httpasm_cookies) · [`httpasm_cookies_create`](#httpasm_cookies_create) · [`httpasm_cookies_destroy`](#httpasm_cookies_destroy) · [`httpasm_cookies_receive`](#httpasm_cookies_receive) · [`httpasm_cookies_write`](#httpasm_cookies_write) · [`httpasm_cookies_set`](#httpasm_cookies_set) · [`httpasm_cookies_remove`](#httpasm_cookies_remove) · [`httpasm_cookies_clear`](#httpasm_cookies_clear) · [`httpasm_cookies_count`](#httpasm_cookies_count) · [`httpasm_cookies_list`](#httpasm_cookies_list)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_cookie_flags"></a>

### `httpasm_cookie_flags`

```c
/* HTTPASM_COOKIE_*: what is said of a cookie (httpasm_cookie.flags), and of a request that asks for cookies
 * (httpasm_cookie_request.flags: HTTPASM_COOKIE_SECURE alone). */
typedef enum httpasm_cookie_flags {
    HTTPASM_COOKIE_PERSISTENT = 1,      /* it has a lifetime of its own (Max-Age or Expires): expires says until
                                           when. Without it a cookie lasts until its session ends, whenever that
                                           is: httpasm_cookies_clear(cookies, HTTPASM_COOKIES_SESSION) */
    HTTPASM_COOKIE_SECURE = 2,          /* sent over https alone; of a request: it goes over https */
    HTTPASM_COOKIE_HTTP_ONLY = 4,       /* not for a page's scripts: told, for whoever has any */
    HTTPASM_COOKIE_HOST_ONLY = 8,       /* for the host in domain alone, not for those below it */
    HTTPASM_COOKIE_SAME_SITE = 0x30,    /* the SameSite attribute, one of the three below; 0: none, or one that is
                                           unknown. Told, never judged: whether a request is a site's own is
                                           known to who has a page open, and a library has none */
    HTTPASM_COOKIE_SAME_SITE_LAX = 0x10,
    HTTPASM_COOKIE_SAME_SITE_STRICT = 0x20,
    HTTPASM_COOKIE_SAME_SITE_NONE = 0x30,
    HTTPASM_COOKIE_FLAGS = 0x3F         /* all of them */
} httpasm_cookie_flags;
```

```c
/* The last date a cookie's times reach, 9999-12-31T23:59:59.999Z: the expiry of one without a lifetime, and of one
 * whose Max-Age passes it. */
#define HTTPASM_COOKIE_NEVER INT64_C(253402300799999)
```

<a id="httpasm_cookie"></a>

### `httpasm_cookie`

```c
/* A cookie (80 octets; struct id 112): what a Set-Cookie value says of one (httpasm_cookie_read), one that a program
 * gives (httpasm_cookies_set), one that a store tells (httpasm_cookies_list). The texts are not NUL-terminated. */
typedef struct httpasm_cookie {
    const uint8_t *name;
    const uint8_t *value;               /* quotes, when it has them, included: they are part of it */
    const uint8_t *domain;              /* without a "." before it */
    const uint8_t *path;                /* NULL: none is given */
    uint32_t name_length;
    uint32_t value_length;
    uint32_t domain_length;             /* 0: none is given */
    uint32_t path_length;
    int64_t expires;                    /* with HTTPASM_COOKIE_PERSISTENT: it is over from this ms on; else
                                           HTTPASM_COOKIE_NEVER */
    int64_t created;                    /* cookies with paths of one length go out in this order */
    int64_t accessed;                   /* when it last went out, or came: to the second in a store */
    uint32_t flags;                     /* httpasm_cookie_flags */
    uint32_t reserved;                  /* zero */
} httpasm_cookie;
```

<a id="httpasm_set_cookie_answer"></a>

### `httpasm_set_cookie_answer`

```c
/* What became of a Set-Cookie value; when several reasons stand against one, the first that was found. */
typedef enum httpasm_set_cookie_answer {
    HTTPASM_SET_COOKIE_KEPT = 0,        /* it is kept, in the place of the one with its name, domain and path if there
                                           was one */
    HTTPASM_SET_COOKIE_EXPIRED = 1,     /* it was over when it came: the one with its name, domain and path is gone.
                                           That is how a server takes a cookie back */
    HTTPASM_SET_COOKIE_MALFORMED = 2,   /* no "=" before the first ";", or no name before the "=" */
    HTTPASM_SET_COOKIE_CONTROL = 3,     /* it holds a control character (HTAB is none here) */
    HTTPASM_SET_COOKIE_TOO_LONG = 4,    /* its name and value together, or its path, pass the store's max_octets */
    HTTPASM_SET_COOKIE_DOMAIN = 5,      /* its Domain does not cover the host it came from */
    HTTPASM_SET_COOKIE_PUBLIC_SUFFIX = 6, /* its Domain is one that everybody registers names under */
    HTTPASM_SET_COOKIE_INSECURE = 7,    /* it is Secure and did not come over https */
    HTTPASM_SET_COOKIE_PREFIX = 8,      /* its name begins with "__Secure-" or "__Host-", in any case, and it is not
                                           what that promises: Secure; and for "__Host-" the host's own (no Domain),
                                           with "Path=/" */
    HTTPASM_SET_COOKIE_SHADOWS = 9,     /* it came over http, and a Secure cookie of its name is kept that it would
                                           stand in for */
    HTTPASM_SET_COOKIE_FULL = 10        /* it came over http, and only a Secure cookie could have made room for it */
} httpasm_set_cookie_answer;
```

<a id="httpasm_cookie_read"></a>

### `httpasm_cookie_read`

```c
/* A Set-Cookie field's value[0..length) read into its parts (RFC 6265 5.2): the lenient reading that browsers have in
 * common, not the grammar servers should keep to. A cookie is up to the first ";", split at its first "="; then its
 * attributes, the last of a name counting, Max-Age before Expires, those unknown ignored. *cookie is written whole,
 * its texts pointing into value: domain with the letters' case as it came, path NULL unless it begins with "/",
 * created and accessed now (from -2^62 to 2^62). Returns HTTPASM_SET_COOKIE_KEPT, _MALFORMED or _CONTROL (*cookie is
 * scratch then). Reads the value alone: whether it may be set at all is asked by httpasm_cookies_receive. */
int httpasm_cookie_read(httpasm_cookie *cookie, const uint8_t *value, size_t length, int64_t now);
```

<a id="httpasm_cookie_date"></a>

### `httpasm_cookie_date`

```c
/* A cookie-date (RFC 6265 5.1.1), text[0..length): the time, the day, the month and the year in any order, with
 * nearly anything between them, a year of two digits in 1970 to 2069; the zone and the day of the week are passed
 * over, and every date is UTC's. Returns 0 with the date in *time (ms), or -1 when it is none (*time stays). */
int httpasm_cookie_date(const uint8_t *text, size_t length, int64_t *time);
```

<a id="httpasm_cookie_domain_match"></a>

### `httpasm_cookie_domain_match`

```c
/* 1 when a host domain-matches a domain (RFC 6265 5.1.3): the same, or below it, the letters' case aside; an address
 * matches itself alone. 0 otherwise. Neither is converted: both as A-labels, or no name outside ASCII matches. */
int httpasm_cookie_domain_match(const uint8_t *host, size_t host_length, const uint8_t *domain,
                                size_t domain_length);
```

<a id="httpasm_cookie_path_match"></a>

### `httpasm_cookie_path_match`

```c
/* 1 when a request's path - without its query - path-matches a cookie's (RFC 6265 5.1.4): the same, or below it.
 * Octet for octet: "/a" is not "/A", and "%2F" is no "/". 0 otherwise. */
int httpasm_cookie_path_match(const uint8_t *path, size_t path_length, const uint8_t *cookie_path,
                              size_t cookie_path_length);
```

<a id="httpasm_cookie_default_path"></a>

### `httpasm_cookie_default_path`

```c
/* The default-path of a cookie that names none (RFC 6265 5.1.4), as a count of the first octets of the target its
 * request was sent for; 0: the default-path is "/". */
size_t httpasm_cookie_default_path(const uint8_t *target, size_t length);
```

<a id="httpasm_cookie_request"></a>

### `httpasm_cookie_request`

```c
/* A request, as far as cookies ask (40 octets; struct id 111): whom a cookie comes from or goes to. */
typedef struct httpasm_cookie_request {
    const uint8_t *host;                /* its URI's host, in any case, without the port (cookies do not see ports,
                                           RFC 6265 8.5): a name - as A-labels, never percent-encoded -, or an
                                           address, IPv6 in its brackets */
    const uint8_t *target;              /* its path; a "?" and what follows are passed over, and what does not begin
                                           with "/" counts as "/" */
    uint32_t host_length;               /* 1 to 255 */
    uint32_t target_length;
    int64_t now;                        /* ms since 1970, by one clock for all of a store's calls */
    uint32_t flags;                     /* HTTPASM_COOKIE_SECURE: it goes over https */
    uint32_t reserved;                  /* zero */
} httpasm_cookie_request;
```

<a id="httpasm_public_suffix_fn"></a>

### `httpasm_public_suffix_fn`

```c
/* Whether everybody can register names under a domain ("co.uk"), so that a cookie for all of it would reach
 * strangers: nonzero. Asked by httpasm_cookies_receive about a Domain attribute that covers the request's host and
 * has two labels or more, in lower case, an absolute name's trailing "." left out (at "a.co.uk." a Domain of "co.uk."
 * is asked about as "co.uk"); never about an address. Called on the thread that receives, with no lock held: it may
 * be slow, and use the store. */
typedef int (*httpasm_public_suffix_fn)(void *context, const uint8_t *domain, size_t length);
```

<a id="httpasm_cookies_options"></a>

### `httpasm_cookies_options`

```c
/* httpasm_cookies_create's options (32 octets; struct id 113). Zero fields take their defaults. */
typedef struct httpasm_cookies_options {
    uint32_t max_cookies;               /* kept in all; 0: HTTPASM_COOKIES_MOST. Past it the least recently used
                                           goes */
    uint32_t max_per_domain;            /* kept of those that name one domain; 0: HTTPASM_COOKIES_PER_DOMAIN.
                                           Footgun: browsers count a whole site's, by a list of public suffixes; here
                                           a server with many names under its own keeps as many for each, and can push
                                           every other site's cookies out. Give one that you do not trust a store of
                                           its own */
    uint32_t max_octets;                /* of a cookie's name and value together, and of its path, 65536 at most;
                                           0: HTTPASM_COOKIE_OCTETS. A longer one is not kept */
    uint32_t flags;                     /* zero */
    httpasm_public_suffix_fn public_suffix; /* NULL: a domain of one label ("com") alone is one. Footgun: no list
                                           of public suffixes comes with the library, for it would be old before the
                                           program is; without one here, a server at a.co.uk can set a cookie that
                                           b.co.uk is sent */
    void *context;                      /* its first argument */
} httpasm_cookies_options;
```

```c
/* The defaults: 3000 and 4096 are the least RFC 6265 asks for (6.1), 180 is what browsers keep of a site (6.1: 50 of a
 * domain). */
#define HTTPASM_COOKIES_MOST 3000
#define HTTPASM_COOKIES_PER_DOMAIN 180
#define HTTPASM_COOKIE_OCTETS 4096
```

<a id="httpasm_cookies"></a>

### `httpasm_cookies`

```c
/* A store of cookies, opaque. Every function below may be called from any number of threads at once, but for destroy.
 * A thread that asks for a request's cookies waits for nobody: it takes no lock, whether cookies are kept or not,
 * unless others change the store all the while. Each answer is one state of the store. */
typedef struct httpasm_cookies httpasm_cookies;
```

<a id="httpasm_cookies_create"></a>

### `httpasm_cookies_create`

```c
/* An empty store: some 8 KiB, and what its cookies take. options may be NULL (every default). NULL, with *error (when
 * error is not NULL) -EINVAL (a flag, or max_octets past 65536), -ENOMEM, or what httpasm_random answered. */
httpasm_cookies *httpasm_cookies_create(const httpasm_cookies_options *options, int *error);
```

<a id="httpasm_cookies_destroy"></a>

### `httpasm_cookies_destroy`

```c
/* Frees the store with its cookies; NULL does nothing. No other call on it may be running, or come after. */
void httpasm_cookies_destroy(httpasm_cookies *cookies);
```

<a id="httpasm_cookies_receive"></a>

### `httpasm_cookies_receive`

```c
/* One Set-Cookie value of an answer to the request from (RFC 6265 5.3): a httpasm_set_cookie_answer, -EINVAL (a host
 * of no octet or of more than 255), or -ENOMEM (the store is as it was). An answer with several Set-Cookie fields has
 * one value each: never joined with commas, as other fields are.
 * Without a Domain the cookie is the host's alone, without a Path it is for what lies beside the request's (its
 * default-path). When there is no room, the least recently used of its domain goes, or of all.
 * Beyond RFC 6265, as browsers do: what the names "__Secure-" and "__Host-" promise is held to; and what comes over
 * http, which anybody on the way can write, neither sets a Secure cookie, nor stands in for one, nor pushes one
 * out. */
int httpasm_cookies_receive(httpasm_cookies *cookies, const httpasm_cookie_request *from,
                            const uint8_t *value, size_t length);
```

<a id="httpasm_cookies_write"></a>

### `httpasm_cookies_write`

```c
/* The Cookie value of a request (RFC 6265 5.4) into out: "name=value" of each cookie that is for it, "; " between
 * two, longer paths first, then older cookies. Returns its octets; 0 when no cookie is for the request, which then
 * has no Cookie field at all. More than capacity: nothing in out means anything, and it is asked again with so much
 * room (and may answer with more: others may have added a cookie since). out may be NULL with a capacity of 0.
 * Every cookie it returns counts as used now; what has expired by now is gone from the store. */
int64_t httpasm_cookies_write(httpasm_cookies *cookies, const httpasm_cookie_request *to,
                              uint8_t *out, size_t capacity);
```

<a id="httpasm_cookies_set"></a>

### `httpasm_cookies_set`

```c
/* A cookie of the program's own, copied into the store, in the place of the one with its name, domain and path: no
 * server's word, so the rules for servers do not speak of it - not the prefixes, nor public suffixes, nor https.
 * domain is needed (a "." before it is dropped, one label makes it HTTPASM_COOKIE_HOST_ONLY); path NULL is "/";
 * expires counts with HTTPASM_COOKIE_PERSISTENT; created and accessed 0 are now, and any other value stands, so that
 * what httpasm_cookies_list told fills another store alike. Returns HTTPASM_SET_COOKIE_KEPT, _EXPIRED or _TOO_LONG;
 * -EINVAL for what could not go out in a field and come back the same - no name, a "=" in it, a ";" anywhere but in
 * the path, a control character, whitespace at an end of a text, a path that does not begin with "/", no domain or one
 * past 255 octets -, for an unknown flag, or when reserved is not zero; -ENOMEM. (A path has a ";" where the request's
 * had one, "/app;v=1/login", and the cookie came without a Path.) */
int httpasm_cookies_set(httpasm_cookies *cookies, const httpasm_cookie *cookie, int64_t now);
```

<a id="httpasm_cookies_remove"></a>

### `httpasm_cookies_remove`

```c
/* The cookie with this name, domain (a "." before it dropped, in any case) and path (NULL: "/") goes; nothing else in
 * *cookie is looked at. Returns 1, or 0 when there is none. */
int httpasm_cookies_remove(httpasm_cookies *cookies, const httpasm_cookie *cookie);
```

```c
/* httpasm_cookies_clear's flag: only the cookies without HTTPASM_COOKIE_PERSISTENT, which "the end of the session"
 * takes (RFC 6265 5.3). What ends a session is the caller's to say: a store knows none. */
#define HTTPASM_COOKIES_SESSION 1
```

<a id="httpasm_cookies_clear"></a>

### `httpasm_cookies_clear`

```c
/* Every cookie goes; with HTTPASM_COOKIES_SESSION those of the session. Returns how many went, or -EINVAL for another
 * flag. */
int httpasm_cookies_clear(httpasm_cookies *cookies, uint32_t flags);
```

<a id="httpasm_cookies_count"></a>

### `httpasm_cookies_count`

```c
/* How many cookies are kept. One that expired counts until a call that names the time - receive, write, set, list -
 * finds it. */
uint32_t httpasm_cookies_count(const httpasm_cookies *cookies);
```

<a id="httpasm_cookies_list"></a>

### `httpasm_cookies_list`

```c
/* What the store keeps, copied into room[0..size): an array of *count httpasm_cookie, then the texts they point to.
 * The cookies the request of would be sent with, in that order - their flags told, none counting as used -; with
 * of->host_length 0 (of->now counts still) all of them, in the order they were created. Returns the octets it takes;
 * more than size: nothing is written but *count, and it is asked again with so much room. room is aligned to 8
 * octets, and may be NULL with a size of 0.
 * Footgun: the copy holds what the cookies hold, a session's secrets often. Holds up those who change the store while
 * it copies. */
int64_t httpasm_cookies_list(httpasm_cookies *cookies, const httpasm_cookie_request *of, void *room,
                             size_t size, uint32_t *count);
```
