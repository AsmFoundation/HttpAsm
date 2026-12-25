; =============================================================================
; semantics/tables.asm - the core's read-only tables, computed by NASM from the grammar.
;
; The class table is not typed in: NASM evaluates each octet against the definitions of
; RFC 5234 appendix B.1 (VCHAR, DIGIT, ALPHA) and RFC 9110 sections 5.5 and 5.6.2 (obs-text,
; tchar), so the table cannot drift from the rules written next to it.
; =============================================================================
default rel
%define HA_DEFINING_TABLES          ; the symbols below are defined here, not extern
%include "httpasm_core.inc"

; HA_IS_TCHAR(c): whether octet c is a tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" /
; "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA (RFC9110-5.6.2-2), the punctuation in
; hex: !=21 #=23 $=24 %=25 &=26 '=27 *=2A +=2B -=2D .=2E ^=5E _=5F `=60 |=7C ~=7E. The one
; definition the class table and the nibble tables (ha_tchar_lo, ha_tchar_hi) are computed
; from, so the scalar and the vector token scans cannot disagree.
%define HA_IS_TCHAR(c) (((c) >= 0x30 && (c) <= 0x39) || ((c) >= 0x41 && (c) <= 0x5A) || ((c) >= 0x61 && (c) <= 0x7A) || (c) == 0x21 || ((c) >= 0x23 && (c) <= 0x27) || (c) == 0x2A || (c) == 0x2B || (c) == 0x2D || (c) == 0x2E || (c) == 0x5E || (c) == 0x5F || (c) == 0x60 || (c) == 0x7C || (c) == 0x7E)

; HA_IS_TARGET(c): whether octet c may stand as is in a request-target (HA_CC_TARGET in
; httpasm_core.inc says why each is there). RFC 3986: unreserved = ALPHA / DIGIT / "-" / "." /
; "_" / "~"; sub-delims = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="; pchar
; adds ":" "@"; path and query add "/" "?"; pct-encoded starts with "%"; IP-literal uses "["
; "]". In hex: -=2D .=2E _=5F ~=7E !=21 $=24 &=26 '=27 (=28 )=29 *=2A +=2B ,=2C ;=3B ==3D :=3A
; @=40 /=2F ?=3F %=25 [=5B ]=5D. The one definition the class table and the nibble table
; ha_target_lo are computed from, so the scalar and the vector target scans cannot disagree.
%define HA_IS_TARGET(c) (((c) >= 0x30 && (c) <= 0x39) || ((c) >= 0x41 && (c) <= 0x5A) || ((c) >= 0x61 && (c) <= 0x7A) || (c) == 0x2D || (c) == 0x2E || (c) == 0x5F || (c) == 0x7E || (c) == 0x21 || (c) == 0x24 || ((c) >= 0x26 && (c) <= 0x2C) || (c) == 0x3B || (c) == 0x3D || (c) == 0x3A || (c) == 0x40 || (c) == 0x2F || (c) == 0x3F || (c) == 0x25 || (c) == 0x5B || (c) == 0x5D)

; HA_IS_TARGET_RUN(c): a target octet that a vector scan passes over without a second look:
; every target octet but "%", whose two HEXDIG the scan must check (RFC 3986 2.1).
%define HA_IS_TARGET_RUN(c) (HA_IS_TARGET(c) && (c) != 0x25)

; HA_IS_LTCHAR(c): a tchar other than A-Z, what an HTTP/2 field name is made of (a token,
; RFC9113-8.2.1-3.1 refusing 0x41-0x5A in it). h2_name's scalar version tests the same pair of
; class bits (HA_CC_TCHAR set, HA_CC_UPPER clear); the nibble table ha_ltchar_lo is computed
; from this definition, so the two versions cannot disagree.
%define HA_IS_LTCHAR(c) (HA_IS_TCHAR(c) && ((c) < 0x41 || (c) > 0x5A))

section .rodata

; -----------------------------------------------------------------------------
; ha_char_class: 256 bytes, one per octet value, each a set of HA_CC_* bits.
; -----------------------------------------------------------------------------
align 64                            ; one table, four cache lines
global ha_char_class:data hidden (ha_char_class.end - ha_char_class)
ha_char_class:
%assign c 0
%rep 256
    %assign bits 0
    %if c >= 0x21 && c <= 0x7E                      ; VCHAR = %x21-7E
        %assign bits bits | HA_CC_VCHAR
    %endif
    %if c >= 0x80                                   ; obs-text = %x80-FF
        %assign bits bits | HA_CC_OBS
    %endif
    %if c == 0x20 || c == 0x09                      ; SP / HTAB
        %assign bits bits | HA_CC_WS
    %endif
    %if c >= 0x30 && c <= 0x39                      ; DIGIT = %x30-39
        %assign bits bits | HA_CC_DIGIT
    %endif
    %if (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A)    ; ALPHA = %x41-5A / %x61-7A
        %assign bits bits | HA_CC_ALPHA
    %endif
    %if c >= 0x41 && c <= 0x5A                      ; A-Z
        %assign bits bits | HA_CC_UPPER
    %endif
    %if HA_IS_TCHAR(c)                              ; tchar (RFC9110-5.6.2-2), defined above
        %assign bits bits | HA_CC_TCHAR
    %endif
    %if HA_IS_TARGET(c)                             ; a request-target octet (RFC 3986), above
        %assign bits bits | HA_CC_TARGET
    %endif
    db      bits
    %assign c c + 1
%endrep
.end:

; -----------------------------------------------------------------------------
; ha_uri_class: 256 bytes, one per octet value, each a set of HA_UC_* bits: which loops over a URI
; reference (semantics/resolve.asm) stop at it. Most octets stop none of them: one test an octet.
; -----------------------------------------------------------------------------
align 64
global ha_uri_class:data hidden (ha_uri_class.end - ha_uri_class)
ha_uri_class:
%assign c 0
%rep 256
    %assign bits 0
    %if !HA_IS_TARGET_RUN(c)                        ; what no URI holds as it is, "#", and "%"
        %assign bits bits | HA_UC_COPY
    %endif
    %if c == 0x2F || c == 0x3F || c == 0x23 || c == 0x5C || c == 0x40       ; / ? # \ @
        %assign bits bits | HA_UC_AUTHORITY
    %endif
    %if c == 0x3F || c == 0x23 || c == 0x2E || c == 0x25 || c == 0x5C       ; ? # \ . % (a "\" may not end this line: NASM would join it to the next)
        %assign bits bits | HA_UC_PATH
    %endif
    db      bits
    %assign c c + 1
%endrep
.end:

; -----------------------------------------------------------------------------
; ha_hex_value: 256 bytes; an octet's value as HEXDIG (RFC 5234 B.1: DIGIT / "A"-"F", and the
; lower-case letters, since ABNF strings are case-insensitive), 0xFF otherwise. Chunk sizes
; (RFC 9112 7.1) and percent-encodings (RFC 3986 2.1) are read through it.
; -----------------------------------------------------------------------------
align 64
global ha_hex_value:data hidden (ha_hex_value.end - ha_hex_value)
ha_hex_value:
%assign c 0
%rep 256
    %if c >= 0x30 && c <= 0x39
        db  c - 0x30
    %elif c >= 0x41 && c <= 0x46
        db  c - 0x41 + 10
    %elif c >= 0x61 && c <= 0x66
        db  c - 0x61 + 10
    %else
        db  0xFF
    %endif
    %assign c c + 1
%endrep
.end:

; -----------------------------------------------------------------------------
; Vector constants for HA_FIELD_VALUE_CLASSIFY (semantics/fields.inc): 16 copies each, aligned
; so that movdqa can load them.
; -----------------------------------------------------------------------------
align 16
global ha_x16_1f:data hidden (ha_x16_1f.end - ha_x16_1f)
ha_x16_1f:  times 16 db 0x1F        ; the highest CTL below SP
.end:
global ha_x16_09:data hidden (ha_x16_09.end - ha_x16_09)
ha_x16_09:  times 16 db 0x09        ; HTAB
.end:
global ha_x16_7f:data hidden (ha_x16_7f.end - ha_x16_7f)
ha_x16_7f:  times 16 db 0x7F        ; DEL
.end:
global ha_x16_0a:data hidden (ha_x16_0a.end - ha_x16_0a)
ha_x16_0a:  times 16 db 0x0A        ; LF
.end:
global ha_x16_0f:data hidden (ha_x16_0f.end - ha_x16_0f)
ha_x16_0f:  times 16 db 0x0F        ; a nibble: what pshufb's index keeps of an octet
.end:

; -----------------------------------------------------------------------------
; ha_lane_window: 16 octets of 0x00, 16 of 0xFF, 16 of 0x00. A 16-octet load from it selects
; lanes of a vector by length without a shift or a table per length: at ha_lane_window + 32 - n
; it is 0xFF in lanes 0..n-1 (the first n octets of a vector loaded at a string's start), at
; ha_lane_window + n it is 0xFF in lanes 16-n..15 (the last n octets of a vector loaded so that
; it ends at the string's end); n = 0..16 either way. Callers read it with movdqu: the offsets
; are not multiples of 16.
; -----------------------------------------------------------------------------
global ha_lane_window:data hidden (ha_lane_window.end - ha_lane_window)
ha_lane_window:
    times 16 db 0x00
    times 16 db 0xFF
    times 16 db 0x00
.end:

; -----------------------------------------------------------------------------
; ha_tchar_lo, ha_tchar_hi: the tchar class as two 16-entry tables for pshufb, one indexed by an
; octet's low nibble and one by its high nibble: an octet is a tchar exactly when its two
; entries share a bit. tchar lives in the rows 0x20-0x7F only (it is visible ASCII), so each of
; those six rows gets a bit of its own (row 2 bit 0 ... row 7 bit 5): the high table holds a
; row's bit, the low table, for each column, the bits of the rows whose octet in that column is
; a tchar. Both are computed from HA_IS_TCHAR, and every one of the 256 octets is checked below
; at assembly time: a wrong table does not assemble.
; -----------------------------------------------------------------------------
global ha_tchar_lo:data hidden (ha_tchar_lo.end - ha_tchar_lo)
ha_tchar_lo:
%assign l 0
%rep 16
    %assign bits 0
    %assign h 2
    %rep 6
        %if HA_IS_TCHAR(h * 16 + l)
            %assign bits bits | (1 << (h - 2))
        %endif
        %assign h h + 1
    %endrep
    db      bits
    %assign l l + 1
%endrep
.end:
global ha_tchar_hi:data hidden (ha_tchar_hi.end - ha_tchar_hi)
ha_tchar_hi:
%assign h 0
%rep 16
    %if h >= 2 && h <= 7
        db  1 << (h - 2)
    %else
        db  0
    %endif
    %assign h h + 1
%endrep
.end:

; The proof: for every octet, the two tables agree with HA_IS_TCHAR (the same arithmetic as the
; tables above, recomputed per octet: a row outside 2-7 has no bit, so nothing there is a tchar).
%assign c 0
%rep 256
    %assign h c >> 4
    %assign l c & 15
    %assign hi_bit 0
    %if h >= 2 && h <= 7
        %assign hi_bit 1 << (h - 2)
    %endif
    %assign lo_bits 0
    %assign r 2
    %rep 6
        %if HA_IS_TCHAR(r * 16 + l)
            %assign lo_bits lo_bits | (1 << (r - 2))
        %endif
        %assign r r + 1
    %endrep
    %if ((lo_bits & hi_bit) != 0) != (HA_IS_TCHAR(c) != 0)
        %error the tchar nibble tables disagree with HA_IS_TCHAR at octet c
    %endif
    %assign c c + 1
%endrep

; -----------------------------------------------------------------------------
; ha_target_lo: HA_IS_TARGET_RUN as a pshufb table by low nibble, paired with ha_tchar_hi (the
; row bit of rows 0x20-0x7F, the only rows that hold target octets): an octet passes a vector
; target scan exactly when its two entries share a bit. A scan stops at every other octet: SP
; (the target's end), "%" (a percent-encoding to check), anything a target may not hold. Checked
; for all 256 octets below; a wrong table does not assemble.
; -----------------------------------------------------------------------------
align 16                            ; movdqa loads it
global ha_target_lo:data hidden (ha_target_lo.end - ha_target_lo)
ha_target_lo:
%assign l 0
%rep 16
    %assign bits 0
    %assign h 2
    %rep 6
        %if HA_IS_TARGET_RUN(h * 16 + l)
            %assign bits bits | (1 << (h - 2))
        %endif
        %assign h h + 1
    %endrep
    db      bits
    %assign l l + 1
%endrep
.end:

; The proof, as for tchar: no target octet lies outside rows 2-7, and within them the tables
; agree with HA_IS_TARGET_RUN octet for octet. (The table's own class bit, HA_CC_TARGET, comes
; from HA_IS_TARGET above: one definition for both.)
%assign c 0
%rep 256
    %assign h c >> 4
    %assign l c & 15
    %assign hi_bit 0
    %if h >= 2 && h <= 7
        %assign hi_bit 1 << (h - 2)
    %endif
    %assign lo_bits 0
    %assign r 2
    %rep 6
        %if HA_IS_TARGET_RUN(r * 16 + l)
            %assign lo_bits lo_bits | (1 << (r - 2))
        %endif
        %assign r r + 1
    %endrep
    %if ((lo_bits & hi_bit) != 0) != (HA_IS_TARGET_RUN(c) != 0)
        %error the target nibble table disagrees with HA_IS_TARGET_RUN at octet c
    %endif
    %assign c c + 1
%endrep

; -----------------------------------------------------------------------------
; ha_ltchar_lo: HA_IS_LTCHAR as a pshufb table by low nibble, paired with ha_tchar_hi (every
; such octet is a tchar, so it lies in rows 0x20-0x7F): an octet may stand in an HTTP/2 field
; name exactly when its two entries share a bit. Rows 4 and 5 lose their letters here, which a
; row bit per row allows (A-O and P-Z are columns of their own rows). Checked for all 256 octets
; below; a wrong table does not assemble.
; -----------------------------------------------------------------------------
align 16                            ; movdqa loads it
global ha_ltchar_lo:data hidden (ha_ltchar_lo.end - ha_ltchar_lo)
ha_ltchar_lo:
%assign l 0
%rep 16
    %assign bits 0
    %assign h 2
    %rep 6
        %if HA_IS_LTCHAR(h * 16 + l)
            %assign bits bits | (1 << (h - 2))
        %endif
        %assign h h + 1
    %endrep
    db      bits
    %assign l l + 1
%endrep
.end:

; The proof, as for tchar: the tables agree with HA_IS_LTCHAR octet for octet. h2_name's scalar
; version tests the class table's HA_CC_TCHAR without HA_CC_UPPER, bits set above from
; HA_IS_TCHAR and from the A-Z range: HA_IS_LTCHAR's two terms, so both versions test the same
; predicate.
%assign c 0
%rep 256
    %assign h c >> 4
    %assign l c & 15
    %assign hi_bit 0
    %if h >= 2 && h <= 7
        %assign hi_bit 1 << (h - 2)
    %endif
    %assign lo_bits 0
    %assign r 2
    %rep 6
        %if HA_IS_LTCHAR(r * 16 + l)
            %assign lo_bits lo_bits | (1 << (r - 2))
        %endif
        %assign r r + 1
    %endrep
    %if ((lo_bits & hi_bit) != 0) != (HA_IS_LTCHAR(c) != 0)
        %error the lower-case tchar nibble table disagrees with HA_IS_LTCHAR at octet c
    %endif
    %assign c c + 1
%endrep
