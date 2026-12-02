#!/usr/bin/env python3
"""limbo.py - packs x509-limbo's pinned suite for benchmarks/bench's rivals/x509_limbo cases (M3 step
6g): every case as the runner needs it, read without a JSON parser - the trusted certificates, the
received list, the time, the purpose, the depth, the peer's name - with the verdicts each side must
give before it is timed: the library's as LimboTests holds it (limbo's expected result, or the
verdict tests/HttpAsm.Tests/data/limbo/deviations.tsv lists), OpenSSL's as openssl-3.5.9.tsv
records it (tests/limbo/openssl.py's run). Since M3 step 7a each case's CRLs go with it: the
library judges every certificate by them (LimboTests' store and options.revocation), OpenSSL by
X509_V_FLAG_CRL_CHECK_ALL as openssl.py's -crl_check_all (the runner reports, never aborts, on a
verdict of OpenSSL's that differs from its file).

Each case is put to both libraries as LimboTests and tests/limbo/openssl.py put it: the library
under HTTPASM_PATH_STRICT (and HTTPASM_PATH_DEPTH for max_chain_depth), the case's purpose if it
names one the library knows, else the engines' (serverAuth for a server's chain, clientAuth for a
client's); OpenSSL under X509_V_FLAG_X509_STRICT and X509_V_FLAG_PARTIAL_CHAIN, sslserver or
sslclient as openssl.py chooses it; a case without validation_time at the pin's time
(2026-11-17T15:57:29Z, LimboTests.PinTime).

Format (little-endian): "HALB", u32 2 (the version: 1 had no CRLs), u32 count; then per case:
  u16 id length, the id;
  u8 family (0 bettertls::nameconstraints, 1 bettertls::pathbuilding, 2 pathological, 3 the rest);
  u8 client (1: CLIENT validation); u8 has depth; u8 the library's verdict (1 SUCCESS);
  u8 OpenSSL's verdict; u8 peer kind (0 none, 1 DNS, 2 IP, 3 RFC822); u16 0;
  u32 depth; u32 the library's purpose (an HTTPASM_EKU_* bit); u32 OpenSSL's (X509_PURPOSE_*: 1
  sslclient, 2 sslserver); u32 key usage (bit i: RFC 5280 4.2.1.3's bit i asked of the end entity;
  bit 31: a usage the library cannot name, which LimboTests refuses); i64 time;
  u16 peer length, the peer's octets and a NUL (not counted);
  u16 trusted count, each: u32 length, DER;  u16 received count (the peer first), each: u32 length, DER;
  u16 CRL count, each: u32 length, DER (the case's "crls", decoded from their PEM).

Usage: python3 -I limbo.py LIMBO.JSON DEVIATIONS.TSV OPENSSL.TSV OUT
Exit status: 0, or 1 when an input does not read as expected.
"""
import base64
import datetime
import json
import struct
import sys

PIN_TIME = int(datetime.datetime(2026, 11, 17, 15, 57, 29, tzinfo=datetime.timezone.utc).timestamp())
OURS = {"serverAuth": 1 << 1, "1.3.6.1.5.5.7.3.1": 1 << 1, "clientAuth": 1 << 2, "1.3.6.1.5.5.7.3.2": 1 << 2,
        "codeSigning": 1 << 3, "1.3.6.1.5.5.7.3.3": 1 << 3, "emailProtection": 1 << 4, "1.3.6.1.5.5.7.3.4": 1 << 4,
        "timeStamping": 1 << 5, "1.3.6.1.5.5.7.3.8": 1 << 5, "OCSPSigning": 1 << 6, "1.3.6.1.5.5.7.3.9": 1 << 6}
THEIRS = {"serverAuth": 2, "1.3.6.1.5.5.7.3.1": 2, "clientAuth": 1, "1.3.6.1.5.5.7.3.2": 1}
USAGES = ["digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement",
          "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"]
KINDS = {"DNS": 1, "IP": 2, "RFC822": 3}


def der(pem: str) -> bytes:
    """A PEM block's octets.

    Args:
        pem: one PEM block (limbo holds one per string).
    Returns:
        Its DER.
    Raises:
        ValueError: the text holds no PEM block.
    """
    lines = pem.strip().splitlines()
    if not lines or not lines[0].startswith("-----BEGIN "):
        raise ValueError("a certificate that is not PEM")
    return base64.b64decode("".join(line for line in lines[1:] if not line.startswith("-----")))


def tsv(path: str) -> dict:
    """An "id TAB SUCCESS|FAILURE TAB text" file's verdicts ("#" lines left out).

    Args:
        path: the file.
    Returns:
        id -> True for SUCCESS.
    Raises:
        ValueError: a line without its verdict.
    """
    verdicts = {}
    for line in open(path, encoding="utf-8"):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.rstrip("\n").split("\t")
        if len(fields) < 2 or fields[1] not in ("SUCCESS", "FAILURE"):
            raise ValueError(f"{path}: {line[:80]}")
        verdicts[fields[0]] = fields[1] == "SUCCESS"
    return verdicts


def family(case_id: str) -> int:
    """The row group a case belongs to (the format's family byte): BetterTLS's two suites apart, as
    they are most of limbo's cases, and the pathological ones apart, as each is built to exhaust a
    validator's resources.

    Args:
        case_id: the limbo testcase's id.
    Returns:
        0 bettertls::nameconstraints, 1 bettertls::pathbuilding, 2 pathological, 3 the rest.
    """
    if case_id.startswith("bettertls::nameconstraints::"):
        return 0
    if case_id.startswith("bettertls::pathbuilding::"):
        return 1
    return 2 if case_id.startswith("pathological::") else 3


def pack(case: dict, listed: dict, openssl: dict) -> bytes:
    """One case in the format above.

    Args:
        case: the limbo testcase.
        listed: deviations.tsv's verdicts (the library's where it differs from limbo).
        openssl: openssl-3.5.9.tsv's verdicts.
    Returns:
        Its octets.
    Raises:
        KeyError: OpenSSL's file has no verdict for the case.
    """
    cid = case["id"]
    expected = case["expected_result"] == "SUCCESS"
    ours = listed.get(cid, expected)
    purposes = case.get("extended_key_usage") or []
    our_purpose = next((OURS[p] for p in purposes if p in OURS), 0)
    if our_purpose == 0:
        our_purpose = 1 << 2 if case["validation_kind"] == "CLIENT" else 1 << 1
    their_purpose = next((THEIRS[p] for p in purposes if p in THEIRS), 0)
    if their_purpose == 0:
        their_purpose = 1 if case["validation_kind"] == "CLIENT" else 2
    usage = 0
    for name in case.get("key_usage") or []:
        usage |= 1 << USAGES.index(name) if name in USAGES else 1 << 31
    when = case.get("validation_time")
    time = int(datetime.datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp()) if when else PIN_TIME
    peer = case.get("expected_peer_name") or {}
    kind = KINDS.get(peer.get("kind"), 0)
    name = (peer.get("value") or "").encode("utf-8") if kind else b""
    depth = case.get("max_chain_depth")
    trusted = [der(p) for p in case["trusted_certs"]]
    received = [der(case["peer_certificate"])] + [der(p) for p in case["untrusted_intermediates"]]
    crls = [der(p) for p in case.get("crls") or []]
    out = bytearray()
    out += struct.pack("<H", len(cid.encode("utf-8"))) + cid.encode("utf-8")
    out += struct.pack("<BBBBBBH", family(cid), case["validation_kind"] == "CLIENT", depth is not None, ours, openssl[cid], kind, 0)
    out += struct.pack("<IIIIq", depth or 0, our_purpose, their_purpose, usage, time)
    out += struct.pack("<H", len(name)) + name + b"\0"
    out += struct.pack("<H", len(trusted)) + b"".join(struct.pack("<I", len(d)) + d for d in trusted)
    out += struct.pack("<H", len(received)) + b"".join(struct.pack("<I", len(d)) + d for d in received)
    out += struct.pack("<H", len(crls)) + b"".join(struct.pack("<I", len(d)) + d for d in crls)
    return bytes(out)


def main() -> int:
    """Packs the suite.

    Returns:
        0, or 1 when an input does not read.
    """
    if len(sys.argv) != 5:
        print("usage: limbo.py LIMBO.JSON DEVIATIONS.TSV OPENSSL.TSV OUT", file=sys.stderr)
        return 1
    try:
        cases = json.load(open(sys.argv[1], encoding="utf-8"))["testcases"]
        listed, openssl = tsv(sys.argv[2]), tsv(sys.argv[3])
        packed = [pack(c, listed, openssl) for c in cases]
    except (OSError, ValueError, KeyError) as e:
        print(f"limbo.py: {e}", file=sys.stderr)
        return 1
    with open(sys.argv[4], "wb") as f:
        f.write(b"HALB" + struct.pack("<II", 2, len(packed)) + b"".join(packed))
    print(f"limbo.py: {len(packed)} cases packed into {sys.argv[4]}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
