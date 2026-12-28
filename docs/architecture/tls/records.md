# The record layer

## TLS 1.3 records

A record key (`httpasm_tls13_record_key`) is one direction's protection under one traffic secret: the suite,
the key made ready for its AEAD, the IV, the sequence number. Its octets are secret: wipe it when done.

- **Sealing** (`httpasm_tls13_seal`): the header, then the AEAD of the content, its type and padding zeros,
  then the tag; the sequence number advances. Content may be built in place.
- **Opening** (`httpasm_tls13_open`): in place, the content then at `record[5..]` with its type. A failure
  names the alert to end the connection with: unexpected_message (an outer type other than application_data,
  a plaintext of zeros only), decode_error, record_overflow (a fragment over 2^14 + 256 octets, or a plaintext
  over the key's limit), bad_record_mac (the tag does not verify - the fragment is then zeros), internal_error
  (the sequence number would wrap).
- **Framing** (`httpasm_tls_record_length`): whether a whole record is there, before it is opened.

## Limits

- **2^14 octets of content** a record, 2^14 + 256 of fragment for application data. A peer's
  `record_size_limit` (RFC 8449) lowers the limit for what we send.
- **AES-GCM seals at most 2^24.5 records under one key** (RFC 9846 5.5): past that a seal refuses, and the
  engine updates its keys first.
- **KeyUpdate epochs:** 2^48 - 1 updates at most a connection.

## In the server

An HTTPS connection borrows a buffer from its worker for the records that come and one for those that go, each for as long as
a record is in it, and holds neither while it idles (see [A server's buffers](../memory-and-threads.md#a-servers-buffers)). The HTTP layers do
not change: they parse plaintext in the connection's input buffer and write plaintext into its output buffer,
as on cleartext. Only the socket's side does:

- **Reading:** the socket's octets land in the TLS input (one whole record at most and part of the next,
  19,456 octets); each record is opened in place there, and its plaintext copied into the HTTP input's room,
  the rest of a record kept for the next call. It reads like a `recv`: a full HTTP input stops it, so the
  HTTP layers' limits and back-pressure hold as on cleartext, and no record can make the input grow by itself.
- **Writing:** the output buffer's plaintext is sealed straight into whole records of up to 2^14 octets in
  the TLS output, with no copy; while a large answer waits, that output holds four records, so a send takes
  64 KiB.
- **Closing:** close_notify goes before the FIN, whoever ends the connection: behind an answer that says so, when a connection idled for too
  long, when the server stops (behind HTTP/2's GOAWAY). Where the end cuts an answer, no close_notify goes, so that the client can tell that
  it has not got all of it.

**The record layer's tiers:** `httpasm_tls13_open` has an AVX2 path (see [CPU tiers](../cpu-tiers.md)), and the
AEADs underneath have theirs: AES-GCM with VAES and VPCLMULQDQ, or AES-NI with PCLMULQDQ; ChaCha20-Poly1305
with AVX2 or SSE.

## TLS 1.2 records

A TLS 1.2 record key is the same structure under a TLS 1.2 suite: AES-GCM's 4-octet salt with an 8-octet
explicit nonce in each record (RFC 5288 3), or ChaCha20-Poly1305's 12-octet IV (RFC 7905). Its fragment is
2^14 + 2,048 octets at most, read whole and judged when complete. **TLS 1.2 cannot rekey** - the engine refuses
renegotiation - so a key's last record ends its connection: an AES-GCM key's 2^24.5th.

## Proven by

RFC 9846 5's registry rows, RFC 8448's traces (each record of its example handshakes sealed and opened
octet for octet), the TLS record fuzzer, BoGo's record cases, and every tier of the AEADs under the tier
program.
