# Versions

## Version 1 and version 2

HttpAsm speaks QUIC version 1 (RFC 9000, `0x00000001`) and version 2 (RFC 9369, `0x6b3343cf`). Version 2 is
version 1 with other constants: its own Initial salt, its own HKDF labels (`quicv2 key`, `quicv2 iv`,
`quicv2 hp`, `quicv2 ku`), its own Retry integrity key, and its long-header packet types renumbered - so a
middlebox that hard-coded version 1's cannot ossify the protocol.

`config.versions` lists a side's versions in its order of preference (version 1 alone by default); a client
starts in `config.version`, the oldest - version 1 - by default (RFC 9368 2.5).

## Compatible version negotiation

RFC 9368 lets a client start in one version and the server switch the connection to another it prefers,
within the same handshake, with no round trip lost: the client's first flight is valid in both, and each side's
`version_information` transport parameter carries the versions it accepts, authenticated by the handshake. A
server that prefers version 2 switches a version-1 client that offers it.

> [!NOTE]
> A defect found by milestone 4's mutation testing of the client: when the server acknowledged the client's
> first datagram in version 1 before switching, the client stalled. It now follows the switch either way (RFC
> 9369 4).

## Version Negotiation

A client's datagram in a version the server does not accept gets a Version Negotiation packet listing the
server's versions (RFC 9000 17.2.1, 6), sent only for a datagram of 1,200 octets or more and from the
rate-limited bucket of stateless replies. A client that receives one and shares no version with it fails
its connect; one that shares a version starts again in it, and ignores any other Version Negotiation that
comes for that new attempt. The server it then reaches must confirm, in its `version_information`, that it
would have chosen that version too - else a forged Version Negotiation took the client somewhere the server
never meant, and the connection closes with VERSION_NEGOTIATION_ERROR. A server that sends no
`version_information` passes only when the new attempt is in version 1: RFC 9368 8 takes such a server as
one of version 1 alone, written before version negotiation was.

## Greasing the QUIC bit

RFC 9287 lets an endpoint that advertises `grease_quic_bit` take packets whose QUIC bit - the second bit of
every header, fixed to 1 in RFC 9000 - is 0, and asks its peer to set that bit at random, so middleboxes cannot
come to rely on it. Our packets carry a random bit from the moment the peer's parameters say it advertised it, and
a 1 before that and toward any peer that did not. `HTTPASM_QUIC_CF_GREASE_BIT` is our own advertisement: with it,
the connection takes the peer's packets whose bit is 0.

## The invariants

RFC 8999's version-independent properties - the long header's version and connection ID fields, the short
header's form, Version Negotiation's shape - are what the datapath reads before it knows a packet's version:
the steering program and the ID table read only those.

## Proven by

The registry's rows of RFC 8999, 9368, 9369 and 9287, RFC 9369's own test vectors for version 2's keys,
OpenSSL 3.5.9's QUIC, and the QUIC client's mutation round (138 mutants), which found the version-switch
stall.
