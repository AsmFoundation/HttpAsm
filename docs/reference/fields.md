# Known fields

Every field record carries its field's id (`httpasm_field.id`), 0 for a name that is not a known field, so code that
looks for a field compares a number, not a string. `httpasm_field_id` finds a name's id and `httpasm_field_name` gives an
id's name. `httpasm_fields.h` defines them, generated from RFC 7541 appendix A, RFC 9204 appendix A, RFC 9113 8.2.2 and
RFC 9110 6.6.2; an id never changes once given.

77 fields:

| Id | Name | Constant |
|---|---|---|
| 1 | `:authority` | `HTTPASM_FIELD_PSEUDO_AUTHORITY` |
| 2 | `:method` | `HTTPASM_FIELD_PSEUDO_METHOD` |
| 3 | `:path` | `HTTPASM_FIELD_PSEUDO_PATH` |
| 4 | `:scheme` | `HTTPASM_FIELD_PSEUDO_SCHEME` |
| 5 | `:status` | `HTTPASM_FIELD_PSEUDO_STATUS` |
| 6 | `accept-charset` | `HTTPASM_FIELD_ACCEPT_CHARSET` |
| 7 | `accept-encoding` | `HTTPASM_FIELD_ACCEPT_ENCODING` |
| 8 | `accept-language` | `HTTPASM_FIELD_ACCEPT_LANGUAGE` |
| 9 | `accept-ranges` | `HTTPASM_FIELD_ACCEPT_RANGES` |
| 10 | `accept` | `HTTPASM_FIELD_ACCEPT` |
| 11 | `access-control-allow-origin` | `HTTPASM_FIELD_ACCESS_CONTROL_ALLOW_ORIGIN` |
| 12 | `age` | `HTTPASM_FIELD_AGE` |
| 13 | `allow` | `HTTPASM_FIELD_ALLOW` |
| 14 | `authorization` | `HTTPASM_FIELD_AUTHORIZATION` |
| 15 | `cache-control` | `HTTPASM_FIELD_CACHE_CONTROL` |
| 16 | `content-disposition` | `HTTPASM_FIELD_CONTENT_DISPOSITION` |
| 17 | `content-encoding` | `HTTPASM_FIELD_CONTENT_ENCODING` |
| 18 | `content-language` | `HTTPASM_FIELD_CONTENT_LANGUAGE` |
| 19 | `content-length` | `HTTPASM_FIELD_CONTENT_LENGTH` |
| 20 | `content-location` | `HTTPASM_FIELD_CONTENT_LOCATION` |
| 21 | `content-range` | `HTTPASM_FIELD_CONTENT_RANGE` |
| 22 | `content-type` | `HTTPASM_FIELD_CONTENT_TYPE` |
| 23 | `cookie` | `HTTPASM_FIELD_COOKIE` |
| 24 | `date` | `HTTPASM_FIELD_DATE` |
| 25 | `etag` | `HTTPASM_FIELD_ETAG` |
| 26 | `expect` | `HTTPASM_FIELD_EXPECT` |
| 27 | `expires` | `HTTPASM_FIELD_EXPIRES` |
| 28 | `from` | `HTTPASM_FIELD_FROM` |
| 29 | `host` | `HTTPASM_FIELD_HOST` |
| 30 | `if-match` | `HTTPASM_FIELD_IF_MATCH` |
| 31 | `if-modified-since` | `HTTPASM_FIELD_IF_MODIFIED_SINCE` |
| 32 | `if-none-match` | `HTTPASM_FIELD_IF_NONE_MATCH` |
| 33 | `if-range` | `HTTPASM_FIELD_IF_RANGE` |
| 34 | `if-unmodified-since` | `HTTPASM_FIELD_IF_UNMODIFIED_SINCE` |
| 35 | `last-modified` | `HTTPASM_FIELD_LAST_MODIFIED` |
| 36 | `link` | `HTTPASM_FIELD_LINK` |
| 37 | `location` | `HTTPASM_FIELD_LOCATION` |
| 38 | `max-forwards` | `HTTPASM_FIELD_MAX_FORWARDS` |
| 39 | `proxy-authenticate` | `HTTPASM_FIELD_PROXY_AUTHENTICATE` |
| 40 | `proxy-authorization` | `HTTPASM_FIELD_PROXY_AUTHORIZATION` |
| 41 | `range` | `HTTPASM_FIELD_RANGE` |
| 42 | `referer` | `HTTPASM_FIELD_REFERER` |
| 43 | `refresh` | `HTTPASM_FIELD_REFRESH` |
| 44 | `retry-after` | `HTTPASM_FIELD_RETRY_AFTER` |
| 45 | `server` | `HTTPASM_FIELD_SERVER` |
| 46 | `set-cookie` | `HTTPASM_FIELD_SET_COOKIE` |
| 47 | `strict-transport-security` | `HTTPASM_FIELD_STRICT_TRANSPORT_SECURITY` |
| 48 | `transfer-encoding` | `HTTPASM_FIELD_TRANSFER_ENCODING` |
| 49 | `user-agent` | `HTTPASM_FIELD_USER_AGENT` |
| 50 | `vary` | `HTTPASM_FIELD_VARY` |
| 51 | `via` | `HTTPASM_FIELD_VIA` |
| 52 | `www-authenticate` | `HTTPASM_FIELD_WWW_AUTHENTICATE` |
| 53 | `access-control-allow-headers` | `HTTPASM_FIELD_ACCESS_CONTROL_ALLOW_HEADERS` |
| 54 | `x-content-type-options` | `HTTPASM_FIELD_X_CONTENT_TYPE_OPTIONS` |
| 55 | `x-xss-protection` | `HTTPASM_FIELD_X_XSS_PROTECTION` |
| 56 | `access-control-allow-credentials` | `HTTPASM_FIELD_ACCESS_CONTROL_ALLOW_CREDENTIALS` |
| 57 | `access-control-allow-methods` | `HTTPASM_FIELD_ACCESS_CONTROL_ALLOW_METHODS` |
| 58 | `access-control-expose-headers` | `HTTPASM_FIELD_ACCESS_CONTROL_EXPOSE_HEADERS` |
| 59 | `access-control-request-headers` | `HTTPASM_FIELD_ACCESS_CONTROL_REQUEST_HEADERS` |
| 60 | `access-control-request-method` | `HTTPASM_FIELD_ACCESS_CONTROL_REQUEST_METHOD` |
| 61 | `alt-svc` | `HTTPASM_FIELD_ALT_SVC` |
| 62 | `content-security-policy` | `HTTPASM_FIELD_CONTENT_SECURITY_POLICY` |
| 63 | `early-data` | `HTTPASM_FIELD_EARLY_DATA` |
| 64 | `expect-ct` | `HTTPASM_FIELD_EXPECT_CT` |
| 65 | `forwarded` | `HTTPASM_FIELD_FORWARDED` |
| 66 | `origin` | `HTTPASM_FIELD_ORIGIN` |
| 67 | `purpose` | `HTTPASM_FIELD_PURPOSE` |
| 68 | `timing-allow-origin` | `HTTPASM_FIELD_TIMING_ALLOW_ORIGIN` |
| 69 | `upgrade-insecure-requests` | `HTTPASM_FIELD_UPGRADE_INSECURE_REQUESTS` |
| 70 | `x-forwarded-for` | `HTTPASM_FIELD_X_FORWARDED_FOR` |
| 71 | `x-frame-options` | `HTTPASM_FIELD_X_FRAME_OPTIONS` |
| 72 | `connection` | `HTTPASM_FIELD_CONNECTION` |
| 73 | `keep-alive` | `HTTPASM_FIELD_KEEP_ALIVE` |
| 74 | `proxy-connection` | `HTTPASM_FIELD_PROXY_CONNECTION` |
| 75 | `te` | `HTTPASM_FIELD_TE` |
| 76 | `trailer` | `HTTPASM_FIELD_TRAILER` |
| 77 | `upgrade` | `HTTPASM_FIELD_UPGRADE` |
