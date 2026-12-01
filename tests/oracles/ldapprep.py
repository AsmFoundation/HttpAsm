#!/usr/bin/env python3
"""ldapprep.py - RFC 4518's LDAP StringPrep for caseIgnoreMatch, written from the RFC alone over
Python's own Unicode 3.2 data (unicodedata.ucd_3_2_0, kept by Python for IDNA: its NFKC and its
categories) and its stringprep module's tables A.1, C.3, C.4, C.5 and C.8: the oracle
tests/HttpAsm.Tests/NameTests.cs holds httpasm_x500_prepare to. Independent of the library's code
and tables (specs/ldapprep.cs builds those from the pinned UnicodeData-3.2.0.txt and RFC 3454's
text); the two share nothing but the documents.

B.2 (case folding for use with NFKC) is read here from RFC 3454's own listing, the pinned copy whose
path is the first argument - not from stringprep.map_table_b2, which derives B.3 from str.lower()
of Python's current Unicode and so case-maps code points Unicode 3.2 left unassigned (U+023D to
U+019A) and maps others to case partners added later (U+10A0 to U+2D00, U+04C0 to U+04CF), unlike
the RFC's table (found by the tests: 191 code points disagreed).

Protocol: one request per line on stdin, "<type> <hex octets>" - type the ASN.1 universal number
of the value's string type (12 UTF8String, 19 PrintableString, 20 TeletexString, 22 IA5String, 28
UniversalString, 30 BMPString), the octets its contents in hexadecimal (empty for none). One answer
per line on stdout, in order: "ok <hex>" (the prepared string's UTF-8), "undefined" (RFC 4518 2:
the value does not decode in its type, or a step fails: a prohibited code point), or "type" (a type
the profile does not prepare). Exits when stdin ends.

Usage: python3 -I ldapprep.py RFC3454.TXT (isolated: no current directory or user site on the
import path).
"""
import re
import stringprep
import sys
import unicodedata

UCD = unicodedata.ucd_3_2_0


def table_b2(path):
    """Reads RFC 3454's table B.2 from the RFC's text.

    Args:
        path: the RFC's text file (specs/rfc/rfc3454.txt, pinned by SHA-256 in documents.json).

    Returns:
        A dict from each listed code point to the string it maps to.

    Raises:
        OSError: the file cannot be read.
        ValueError: the table's start or end line is missing, or it lists nothing.
    """
    text = open(path, encoding="ascii").read()
    start = text.index("----- Start Table B.2 -----")
    end = text.index("----- End Table B.2 -----", start)
    entry = re.compile(r"^   ([0-9A-F]{4,6}); ([0-9A-F ]+);", re.M)
    table = {int(m.group(1), 16): "".join(chr(int(h, 16)) for h in m.group(2).split())
             for m in entry.finditer(text, start, end)}
    if not table:
        raise ValueError("RFC 3454's table B.2 lists nothing")
    return table


B2 = {}


def ranges(*spans):
    """Builds a set of code points from spans, as RFC 4518 2.2 lists them.

    Args:
        *spans: (first, last) tuples, inclusive, or single code points.

    Returns:
        The set of every code point named.
    """
    out = set()
    for s in spans:
        first, last = s if isinstance(s, tuple) else (s, s)
        out.update(range(first, last + 1))
    return out


# RFC 4518 2.2, as its text lists them (errata 860: the variation selectors are FE00-FE0F).
TO_NOTHING = ranges(0x00AD, 0x1806, 0x034F, (0x180B, 0x180D), (0xFE00, 0xFE0F), 0xFFFC,
                    (0x0000, 0x0008), (0x000E, 0x001F), (0x007F, 0x0084), (0x0086, 0x009F), 0x06DD,
                    0x070F, 0x180E, (0x200C, 0x200F), (0x202A, 0x202E), (0x2060, 0x2063),
                    (0x206A, 0x206F), 0xFEFF, (0xFFF9, 0xFFFB), (0x1D173, 0x1D17A), 0xE0001,
                    (0xE0020, 0xE007F), 0x200B)
TO_SPACE = ranges((0x0009, 0x000D), 0x0085, 0x0020, 0x00A0, 0x1680, (0x2000, 0x200A),
                  (0x2028, 0x2029), 0x202F, 0x205F, 0x3000)
PRINTABLE = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?")


def transcode(kind, octets):
    """RFC 4518 2.1's Transcode: a value's code points in its ASN.1 string type.

    TeletexString's mapping is "a local matter" in the RFC: ISO 8859-1 here, as the library
    documents it. A BMPString's surrogate code units stay code points (C.5 prohibits them later).

    Args:
        kind: the universal tag number of the string type (12, 19, 20, 22, 28 or 30).
        octets: the value's contents octets.

    Returns:
        The code points, or None when the octets do not decode in the type (a PrintableString
        character outside its set, IA5String past ASCII, UTF-8 that is not, a BMPString of odd
        length, a UniversalString not of whole 4-octet units or past U+10FFFF).

    Raises:
        KeyError: kind is not one of the six types (main() answers "type" before calling).
    """
    if kind == 19:
        return [b for b in octets] if all(b in PRINTABLE for b in octets) else None
    if kind == 22:
        return [b for b in octets] if all(b < 0x80 for b in octets) else None
    if kind == 20:
        return list(octets)
    if kind == 12:
        try:
            return [ord(c) for c in octets.decode("utf-8", errors="strict")]
        except UnicodeDecodeError:
            return None
    if kind == 30:
        if len(octets) % 2:
            return None
        return [int.from_bytes(octets[i:i + 2], "big") for i in range(0, len(octets), 2)]
    if kind == 28:
        if len(octets) % 4:
            return None
        cps = [int.from_bytes(octets[i:i + 4], "big") for i in range(0, len(octets), 4)]
        return cps if all(c <= 0x10FFFF for c in cps) else None
    raise KeyError(kind)


def prohibited(ch):
    """RFC 4518 2.4's Prohibit for one character of the normalized string.

    Args:
        ch: one character (a one-code-point str).

    Returns:
        True when it is in RFC 3454's A.1 (unassigned), C.8, C.3, C.4 or C.5, or is U+FFFD: the
        whole preparation then fails.
    """
    return (stringprep.in_table_a1(ch) or stringprep.in_table_c8(ch) or stringprep.in_table_c3(ch)
            or stringprep.in_table_c4(ch) or stringprep.in_table_c5(ch) or ch == "�")


def insignificant_spaces(s):
    """RFC 4518 2.6.1's Insignificant Space Handling for an attribute value.

    A space is U+0020 followed by no combining mark (General_Category M*); a SPACE before a mark
    is an ordinary character.

    Args:
        s: the normalized string (Map's separators already SPACE).

    Returns:
        Exactly two SPACEs when s holds nothing but spaces (or nothing); otherwise s with one
        SPACE first, one last, and every inner run of spaces as two SPACEs.
    """
    space = [c == " " and not (i + 1 < len(s) and UCD.category(s[i + 1]).startswith("M"))
             for i, c in enumerate(s)]
    if all(space):
        return "  "
    start = space.index(False)
    end = len(s) - space[::-1].index(False)
    out, run = [" "], False
    for i in range(start, end):
        if space[i]:
            run = True
            continue
        if run:
            out.append("  ")
            run = False
        out.append(s[i])
    out.append(" ")
    return "".join(out)


def prepare(kind, octets):
    """The six steps of RFC 4518 2 for caseIgnoreMatch (Map with B.2's case folding).

    Args:
        kind: the universal tag number of the value's string type (one of the six).
        octets: the value's contents octets.

    Returns:
        The prepared string, or None when the assertion evaluates to Undefined: the value does
        not decode, or the normalized string holds a prohibited code point.

    Raises:
        KeyError: kind is not one of the six types (from transcode).
    """
    cps = transcode(kind, octets)
    if cps is None:
        return None
    mapped = []
    for c in cps:
        if c in TO_NOTHING:
            continue
        if c in TO_SPACE:
            mapped.append(" ")
            continue
        mapped.append(B2.get(c, chr(c)))
    normalized = UCD.normalize("NFKC", "".join(mapped))
    if any(prohibited(ch) for ch in normalized):
        return None
    return insignificant_spaces(normalized)


def main():
    """Answers stdin's requests in order, one line each (the module docstring's protocol).

    Raises:
        ValueError: a request line's type is not a number or its octets are not hexadecimal (the
            test that writes them is wrong; the traceback ends the run, and the test sees the
            answers stop), or RFC 3454's table B.2 cannot be found in the file given.
        OSError: the RFC's file cannot be read.
        IndexError: no file was given.
    """
    B2.update(table_b2(sys.argv[1]))
    out = sys.stdout
    for line in sys.stdin:
        parts = line.split()
        if not parts:
            continue
        kind = int(parts[0])
        octets = bytes.fromhex(parts[1]) if len(parts) > 1 else b""
        if kind not in (12, 19, 20, 22, 28, 30):
            out.write("type\n")
            continue
        result = prepare(kind, octets)
        # surrogatepass: a BMPString's lone surrogate is prohibited (C.5) before it is encoded, so
        # none reaches here; the flag keeps an encoding error from masking a disagreement.
        out.write("undefined\n" if result is None else "ok " + result.encode("utf-8", "surrogatepass").hex() + "\n")
    out.flush()


if __name__ == "__main__":
    main()
