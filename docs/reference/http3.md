# HTTP/3

(M4 step 7b) HTTP/3's frames (RFC 9114 7) and unidirectional stream headers (6.2). A reader per stream, in caller memory, is fed the stream's octets in pieces of any size - as QUIC hands them over, gone after the call: a header or varint cut between pieces is kept inside the reader - and reports one event a call: FRAME    a frame this side acts on: DATA, HEADERS (value: the payload's length; PAYLOAD and END follow), SETTINGS (SETTING events and END follow), PUSH\_PROMISE (id: the push ID, value: the field section's length; PAYLOAD and END follow), or CANCEL\_PUSH, GOAWAY, MAX\_PUSH\_ID (value: its one varint; the frame is whole, no END) PAYLOAD  data/size: payload octets in place in the input (a QPACK stream's octets too) END      the frame's payload is complete SETTING  id/value: one setting of the three this side knows (others are ignored) STREAM   a unidirectional stream's type (and a push stream's push ID, in id) A frame where RFC 9114 does not allow it, from the wrong side, of HTTP/2's reserved types, or whose payload is not exactly its fields fails at once, as a connection error: the negated HTTP/3 error code, for the caller's CONNECTION\_CLOSE. Types this side does not know are skipped (RFC 9114 9); a control stream must start with SETTINGS. What depends on the connection's state - push IDs allowed, GOAWAY's IDs only falling, one control stream per peer, the order of HEADERS and DATA in a message - is the caller's.

**In this section:** [`httpasm_h3_reader`](#httpasm_h3_reader) · [`httpasm_h3_event`](#httpasm_h3_event) · [`httpasm_h3_setting`](#httpasm_h3_setting) · [`httpasm_h3_reader_init`](#httpasm_h3_reader_init) · [`httpasm_h3_read`](#httpasm_h3_read) · [`httpasm_h3_reader_end`](#httpasm_h3_reader_end) · [`httpasm_h3_write_head`](#httpasm_h3_write_head) · [`httpasm_h3_write_value`](#httpasm_h3_write_value) · [`httpasm_h3_write_promise`](#httpasm_h3_write_promise) · [`httpasm_h3_write_settings`](#httpasm_h3_write_settings)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_H3_FRAME_DATA           0x00
#define HTTPASM_H3_FRAME_HEADERS        0x01
#define HTTPASM_H3_FRAME_CANCEL_PUSH    0x03
#define HTTPASM_H3_FRAME_SETTINGS       0x04
#define HTTPASM_H3_FRAME_PUSH_PROMISE   0x05
#define HTTPASM_H3_FRAME_GOAWAY         0x07
#define HTTPASM_H3_FRAME_MAX_PUSH_ID    0x0d
```

```c
#define HTTPASM_H3_STREAM_CONTROL       0x00    /* a unidirectional stream's type */
#define HTTPASM_H3_STREAM_PUSH          0x01
#define HTTPASM_H3_STREAM_QPACK_ENCODER 0x02    /* RFC 9204 4.2 */
#define HTTPASM_H3_STREAM_QPACK_DECODER 0x03
```

```c
#define HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY 0x01    /* RFC 9204 5 */
#define HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE   0x06
#define HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS    0x07    /* RFC 9204 5 */
```

```c
/* HTTP/3's error codes (RFC 9114 8.1), as on the wire: httpasm_h3_read and
 * httpasm_h3_reader_end return them negated. */
#define HTTPASM_H3_NO_ERROR                 0x0100
#define HTTPASM_H3_GENERAL_PROTOCOL_ERROR   0x0101
#define HTTPASM_H3_INTERNAL_ERROR           0x0102
#define HTTPASM_H3_STREAM_CREATION_ERROR    0x0103
#define HTTPASM_H3_CLOSED_CRITICAL_STREAM   0x0104
#define HTTPASM_H3_FRAME_UNEXPECTED         0x0105
#define HTTPASM_H3_FRAME_ERROR              0x0106
#define HTTPASM_H3_EXCESSIVE_LOAD           0x0107
#define HTTPASM_H3_ID_ERROR                 0x0108
#define HTTPASM_H3_SETTINGS_ERROR           0x0109
#define HTTPASM_H3_MISSING_SETTINGS         0x010a
#define HTTPASM_H3_REQUEST_REJECTED         0x010b
#define HTTPASM_H3_REQUEST_CANCELLED        0x010c
#define HTTPASM_H3_REQUEST_INCOMPLETE       0x010d
#define HTTPASM_H3_MESSAGE_ERROR            0x010e
#define HTTPASM_H3_CONNECT_ERROR            0x010f
#define HTTPASM_H3_VERSION_FALLBACK         0x0110
```

```c
#define HTTPASM_H3_READ_REQUEST         0       /* httpasm_h3_reader_init: a request stream */
#define HTTPASM_H3_READ_UNI             1       /* a unidirectional stream the peer opened */
#define HTTPASM_H3_READ_FROM_SERVER     0x100   /* or'ed in: the peer is the server */
```

```c
#define HTTPASM_H3_EVENT_NONE           0       /* every octet taken, nothing to report: give more */
#define HTTPASM_H3_EVENT_FRAME          1
#define HTTPASM_H3_EVENT_PAYLOAD        2
#define HTTPASM_H3_EVENT_END            3
#define HTTPASM_H3_EVENT_SETTING        4
#define HTTPASM_H3_EVENT_STREAM         5
```

```c
#define HTTPASM_H3_READER_SIZE          48      /* a reader's octets */
#define HTTPASM_H3_SETTINGS_MAX         64      /* the most settings httpasm_h3_write_settings takes */
```

<a id="httpasm_h3_reader"></a>

### `httpasm_h3_reader`

```c
typedef struct httpasm_h3_reader httpasm_h3_reader;     /* opaque: HTTPASM_H3_READER_SIZE octets */
```

<a id="httpasm_h3_event"></a>

### `httpasm_h3_event`

```c
/* What one httpasm_h3_read call found (48 octets); the fields its event does not name are 0. */
typedef struct httpasm_h3_event {
    uint32_t event;                     /* HTTPASM_H3_EVENT_* */
    uint32_t reserved;
    uint64_t type;                      /* the frame's type; STREAM: the stream's; a QPACK
                                           stream's PAYLOAD: the stream's */
    uint64_t value;                     /* FRAME: the payload's or field section's length, or the
                                           frame's one value; SETTING: the setting's value */
    uint64_t id;                        /* PUSH_PROMISE's or a push stream's push ID; SETTING: the
                                           identifier */
    const uint8_t *data;                /* PAYLOAD: octets inside the input */
    size_t size;                        /* PAYLOAD: how many (never 0) */
} httpasm_h3_event;
```

<a id="httpasm_h3_setting"></a>

### `httpasm_h3_setting`

```c
/* One setting for httpasm_h3_write_settings (16 octets). */
typedef struct httpasm_h3_setting {
    uint64_t id;
    uint64_t value;
} httpasm_h3_setting;
```

<a id="httpasm_h3_reader_init"></a>

### `httpasm_h3_reader_init`

```c
/* Makes reader a reader of one stream from its first octet: HTTPASM_H3_READ_REQUEST or
 * HTTPASM_H3_READ_UNI, with HTTPASM_H3_READ_FROM_SERVER when this side is the client. 0, or -1
 * for any other kind (the reader untouched). */
int httpasm_h3_reader_init(httpasm_h3_reader *reader, uint32_t kind);
```

<a id="httpasm_h3_read"></a>

### `httpasm_h3_read`

```c
/* Reads in[0..length), the stream's next octets, up to the first thing to report. Returns the
 * octets taken (give the rest again with whatever follows it) and fills *event; NONE means all
 * were taken and more are needed. END, and an empty payload's events, take no octet: a call with
 * length 0 reports them. Or a connection error, -HTTPASM_H3_FRAME_UNEXPECTED, -MISSING_SETTINGS,
 * -FRAME_ERROR, -SETTINGS_ERROR, -ID_ERROR (a server's GOAWAY naming no client-initiated
 * bidirectional stream) or -STREAM_CREATION_ERROR (a push stream from a client), which every
 * later call reports again. A unidirectional stream of an unknown type is reported (STREAM) and
 * then discarded, every octet taken: or stop reading it, with H3_STREAM_CREATION_ERROR. */
int64_t httpasm_h3_read(httpasm_h3_reader *reader, const uint8_t *in, size_t length,
                        httpasm_h3_event *event);
```

<a id="httpasm_h3_reader_end"></a>

### `httpasm_h3_reader_end`

```c
/* The stream ended cleanly (its FIN) after every octet before it was read: 0 between frames
 * (or with a frame's END not collected), before a unidirectional stream's header is whole, or on
 * a discarded stream; -HTTPASM_H3_FRAME_ERROR inside a frame; -HTTPASM_H3_CLOSED_CRITICAL_STREAM
 * for the control stream or a QPACK stream; or the error httpasm_h3_read reported. */
int httpasm_h3_reader_end(const httpasm_h3_reader *reader);
```

<a id="httpasm_h3_write_head"></a>

### `httpasm_h3_write_head`

```c
/* Writes the head (type, length) of a frame whose payload the caller sends after it: DATA,
 * HEADERS, or a type RFC 9114 does not define (an extension's, a reserved 0x1f * N + 0x21 one).
 * Returns its octets, or 0: another type (the control frames have their own writers; HTTP/2's
 * reserved types are never sent), a value past 2^62 - 1, or no room (out's octets unspecified). */
size_t httpasm_h3_write_head(uint8_t *out, size_t cap, uint64_t type, uint64_t length);
```

<a id="httpasm_h3_write_value"></a>

### `httpasm_h3_write_value`

```c
/* Writes CANCEL_PUSH, GOAWAY or MAX_PUSH_ID with its one value. Its octets (3 to 10), or 0 -
 * nothing written - for another type, a value past 2^62 - 1, or no room. */
size_t httpasm_h3_write_value(uint8_t *out, size_t cap, uint64_t type, uint64_t value);
```

<a id="httpasm_h3_write_promise"></a>

### `httpasm_h3_write_promise`

```c
/* Writes a PUSH_PROMISE's head - its Length counting the push ID and section_length octets of
 * field section, which the caller sends right after it. Its octets, or 0: push_id or the
 * payload's length past 2^62 - 1, or no room (out's octets unspecified). */
size_t httpasm_h3_write_promise(uint8_t *out, size_t cap, uint64_t push_id,
                                uint64_t section_length);
```

<a id="httpasm_h3_write_settings"></a>

### `httpasm_h3_write_settings`

```c
/* Writes a SETTINGS frame of the count settings, in order (include a reserved 0x1f * N + 0x21
 * one: RFC 9114 7.2.4.1). Its octets, or 0 - nothing written - for an HTTP/2 identifier (0x00,
 * 0x02-0x05), an identifier given twice, a value past 2^62 - 1, more than HTTPASM_H3_SETTINGS_MAX
 * settings, or no room. */
size_t httpasm_h3_write_settings(uint8_t *out, size_t cap, const httpasm_h3_setting *settings,
                                 uint32_t count);
```
