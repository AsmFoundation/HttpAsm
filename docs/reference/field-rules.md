# Field rules

Field rules (RFC 9110 sections 5.1, 5.5, 5.6.2)

**In this section:** [`httpasm_token_length`](#httpasm_token_length) · [`httpasm_field_value_scan`](#httpasm_field_value_scan) · [`httpasm_field_id`](#httpasm_field_id) · [`httpasm_field_name`](#httpasm_field_name)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_token_length"></a>

### `httpasm_token_length`

```c
/* The number of leading octets of p[0..n) that are tchar, n when all are. p holds a valid token
 * (a method, a field name) when n > 0 and the result is n. Reads nothing past p + n; p may be
 * NULL when n is 0. */
size_t httpasm_token_length(const uint8_t *p, size_t n);
```

<a id="httpasm_field_value_scan"></a>

### `httpasm_field_value_scan`

```c
/* The index of the first octet of p[0..n) that a field value may not hold, n when there is none.
 * The forbidden octets are the control characters other than HTAB: 0x00-0x08, 0x0A-0x1F, 0x7F.
 * CR, LF and NUL must never reach a peer. HttpAsm also refuses the other control characters,
 * which RFC 9110 lets a recipient keep. Whitespace at the value's ends is not checked: HTTP/1.1
 * trims it, and HTTP/2 and HTTP/3 forbid it. May read up to 16 octets from p when n < 16, but
 * only within p's 4 KiB page, which cannot fault. p may be NULL when n is 0. */
size_t httpasm_field_value_scan(const uint8_t *p, size_t n);
```

<a id="httpasm_field_id"></a>

### `httpasm_field_id`

```c
/* The HTTPASM_FIELD_* id of a field name, compared without regard to case (RFC 9110 5.1); 0 when
 * the name is not a known field or not a token. */
uint32_t httpasm_field_id(const uint8_t *name, size_t n);
```

<a id="httpasm_field_name"></a>

### `httpasm_field_name`

```c
/* A known field's name, lower case and not NUL-terminated, with its length in *length; NULL and
 * 0 for an id that is not a known field's. length may be NULL. */
const uint8_t *httpasm_field_name(uint32_t id, size_t *length);
```
