# Packets and frames

QUIC's codecs stand alone - a datapath routing datagrams, a test, another stack's transport can use them -
and the connection reads and writes through them.

## Integers

Every QUIC integer is a variable-length integer (RFC 9000 16): one, two, four or eight octets, as the first
octet's two high bits say. The reader accepts any of the four lengths for any value, as RFC 9000 16 allows
("values do not need to be encoded on the minimum number of bytes"); a frame type must be minimal, which the
frame parser checks. The writer always writes the shortest encoding, and nothing past 2^62 - 1.

## Packet numbers

- **Sending:** the library's connections send every packet number in four octets, whatever the number and
  however far it is past what the peer acknowledged, so that nothing of a packet's construction - its header's
  length, its payload's offset, the AEAD's split of header and payload - can reveal the number's encoded size
  (RFC 9001 9.5). Four octets hold far more than twice any range in flight (RFC 9000 17.1). For a caller that
  builds its own packets, `httpasm_quic_pn_length` gives the shortest encoding 17.1 allows: the whole number
  while nothing is acknowledged, else enough for "more than twice as large a range as the difference" - one octet
  more than appendix A.2's sample code gives when the difference is a power of two.
- **Receiving:** `httpasm_quic_pn_decode` recovers the full number from its truncation, branch-free (RFC
  9000 A.3), with one rule past the sample code: at the top of the number space an answer of 2^62 or more,
  which no packet number is, steps down a window.

## Packets

The codec reads every header form: long headers (Initial, 0-RTT, Handshake, Retry, Version Negotiation) and
short (1-RTT), with a datagram's packets one after another. The latency spin bit is not used: a short header's
Spin bit is drawn at random for each packet, and ignored on receipt (RFC 9000 17.4). The three packets a server sends without a
connection have writers of their own: Version Negotiation (RFC 9000 17.2.1, RFC 9368), Retry (17.2.5, its
integrity tag by RFC 9001 5.8 under each version's key) and Stateless Reset (10.3, its token derived from
the connection ID under the server's static key, so any instance holding the key can make it again).

## Frames

Every frame of RFC 9000 19 and RFC 9221's DATAGRAM is parsed and written: PADDING, PING, ACK with or without
ECN counts, RESET_STREAM, STOP_SENDING, CRYPTO, NEW_TOKEN, STREAM, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
DATA_BLOCKED, STREAM_DATA_BLOCKED, STREAMS_BLOCKED, NEW_CONNECTION_ID, RETIRE_CONNECTION_ID,
PATH_CHALLENGE, PATH_RESPONSE, CONNECTION_CLOSE (transport and application), HANDSHAKE_DONE, DATAGRAM.
A frame where its packet type may not carry it, or malformed, is the error RFC 9000 names (FRAME_ENCODING_ERROR,
PROTOCOL_VIOLATION ...), returned negated for the caller's CONNECTION_CLOSE.

> [!NOTE]
> A defect found on 2026-12-10, when the connection fuzzer's corpus was replayed at every tier and two tiers
> disagreed: a frame type cut short at a packet's end left the frame view's type unset, and four octets of
> the caller's stack went to the peer in the CONNECTION_CLOSE's frame-type field. A cut-short type is now
> reported as 0, RFC 9000 19.19's frame type for an unknown one.

## Transport parameters

The transport parameters (RFC 9000 18) are encoded and checked both ways: every parameter's range and
role (a client's `original_destination_connection_id` is a violation), RFC 9368's `version_information`,
RFC 9221's `max_datagram_frame_size`, RFC 9287's `grease_quic_bit`, and a server's `preferred_address`. They
travel inside TLS: the client's in its ClientHello, the server's in EncryptedExtensions, at most 2,048 octets
either way.

## Proven by

The registry's rows of RFC 9000 12, 16-19, the QUIC codec fuzzer, the packet-protection fuzzer, and both
roles against OpenSSL 3.5's QUIC (see [Interop](../../proof/interop.md)).
