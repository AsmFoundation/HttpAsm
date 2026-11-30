; =============================================================================
; compress/zstd_encode.asm - Zstandard compression (RFC 8878), M2 step 4g: what a TLS endpoint
; sends as its CompressedCertificate under "zstd" (RFC 8879 4). Like the other encoders here,
; ratio before speed: a configuration compresses its certificate messages once, at init.
;
; The frame: one Zstandard frame with its Frame_Content_Size, a single segment (the window is the
; content) up to 2^27 octets, else a 16 KiB window; no checksum, no dictionary. Blocks of 16 KiB
; of input at most (ending early when 2,048 sequences fill one), each the smallest of: an RLE
; block (one octet repeated; extended while it repeats, to Block_Maximum_Size), a compressed
; block, a raw block (joined to a raw block just before it while the two fit Block_Maximum_Size:
; one header for both).
;
; A compressed block (3.1.1.3): LZ77 over a 16 KiB window (hash chains on 3 octets, 4,096 heads,
; 128 links; a 3-octet match from the chain only within 1 KiB), each sequence the literals before
; a match and the match. Matches are chosen by gain, the reference lazy parser's estimate: 4 x
; the length less the bits of the Offset_Value it would take - so the decoder's repeat offsets,
; tried first, win ties and near-ties; one step of lazy matching takes the next position's match
; only when its gain beats this one's by more than a literal's (4). An offset the decoder's three repeat
; offsets name takes Offset_Value 1-3 (with no literals before it, their shifted meaning), any
; other the offset + 3; the repeat offsets move as the decoder moves them. Literals: raw, RLE,
; or Huffman-coded (codes of 11 bits at most, canonical as RFC 8878 4.2.1 orders them; one
; stream when its sizes fit 10 bits, else four of (n + 3) / 4; the weights FSE-coded or direct,
; the smaller) - the smallest. Sequences: each code table (literal lengths, offsets, match
; lengths) predefined, RLE or FSE-described, the cheapest by an estimate in 1/256 bits (each
; count times log - log2 of its share, plus the description's bits); the bitstream as the
; reference writes it: the states set by the last sequence's codes, the sequences from the last
; to the first (codes OF, ML, LL; extra bits LL, ML, OF), the states flushed ML, OF, LL, the end
; mark. A block whose compressed form is not smaller goes raw, and the repeat offsets its parse
; moved go back to what the decoder will hold. Nothing here is secret: no constant-time marks.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .rodata
align 16
; the literal length code of a length below 64 (RFC 8878 3.1.1.3.2.1.1); 64 and up: highbit + 19
ze_ll_code:     db 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
                db 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 20, 20, 21, 21, 21, 21
                db 22, 22, 22, 22, 22, 22, 22, 22, 23, 23, 23, 23, 23, 23, 23, 23
                db 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24, 24
; the match length code of a match length less 3 below 128; 128 and up: highbit + 36
ze_ml_code:     db 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
                db 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
                db 32, 32, 33, 33, 34, 34, 35, 35, 36, 36, 36, 36, 37, 37, 37, 37
                db 38, 38, 38, 38, 38, 38, 38, 38, 39, 39, 39, 39, 39, 39, 39, 39
                times 16 db 40
                times 16 db 41
                times 32 db 42
; the codes' extra bits (their baselines are multiples of 2^bits: a value's low bits are its
; extra bits)
ze_ll_bits:     db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
ze_ml_bits:     db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
                db 1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
align 2
; the predefined distributions (3.1.1.3.2.2): literal lengths (36 codes, accuracy 6), match
; lengths (53, accuracy 6), offsets (29, accuracy 5); -1 is "less than 1"
ze_ll_default:  dw 4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1
                dw 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1
                dw -1, -1, -1, -1
ze_ml_default:  dw 1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1
                dw -1, -1, -1, -1, -1
ze_of_default:  dw 1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1
                dw 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1
; round(256 log2 n) for n = 0 (unused) to 512: a share's cost is 256 log - this
ze_log2:        dw 0, 0, 256, 406, 512, 594, 662, 719, 768, 812, 850, 886, 918, 947, 975, 1000
                dw 1024, 1046, 1068, 1087, 1106, 1124, 1142, 1158, 1174, 1189, 1203, 1217, 1231, 1244, 1256, 1268
                dw 1280, 1291, 1302, 1313, 1324, 1334, 1343, 1353, 1362, 1372, 1380, 1389, 1398, 1406, 1414, 1422
                dw 1430, 1437, 1445, 1452, 1459, 1466, 1473, 1480, 1487, 1493, 1500, 1506, 1512, 1518, 1524, 1530
                dw 1536, 1542, 1547, 1553, 1558, 1564, 1569, 1574, 1580, 1585, 1590, 1595, 1599, 1604, 1609, 1614
                dw 1618, 1623, 1628, 1632, 1636, 1641, 1645, 1649, 1654, 1658, 1662, 1666, 1670, 1674, 1678, 1682
                dw 1686, 1690, 1693, 1697, 1701, 1705, 1708, 1712, 1715, 1719, 1722, 1726, 1729, 1733, 1736, 1739
                dw 1743, 1746, 1749, 1752, 1756, 1759, 1762, 1765, 1768, 1771, 1774, 1777, 1780, 1783, 1786, 1789
                dw 1792, 1795, 1798, 1801, 1803, 1806, 1809, 1812, 1814, 1817, 1820, 1822, 1825, 1828, 1830, 1833
                dw 1836, 1838, 1841, 1843, 1846, 1848, 1851, 1853, 1855, 1858, 1860, 1863, 1865, 1867, 1870, 1872
                dw 1874, 1877, 1879, 1881, 1884, 1886, 1888, 1890, 1892, 1895, 1897, 1899, 1901, 1903, 1905, 1908
                dw 1910, 1912, 1914, 1916, 1918, 1920, 1922, 1924, 1926, 1928, 1930, 1932, 1934, 1936, 1938, 1940
                dw 1942, 1944, 1946, 1947, 1949, 1951, 1953, 1955, 1957, 1959, 1961, 1962, 1964, 1966, 1968, 1970
                dw 1971, 1973, 1975, 1977, 1978, 1980, 1982, 1984, 1985, 1987, 1989, 1990, 1992, 1994, 1995, 1997
                dw 1999, 2000, 2002, 2004, 2005, 2007, 2008, 2010, 2012, 2013, 2015, 2016, 2018, 2020, 2021, 2023
                dw 2024, 2026, 2027, 2029, 2030, 2032, 2033, 2035, 2036, 2038, 2039, 2041, 2042, 2044, 2045, 2047
                dw 2048, 2049, 2051, 2052, 2054, 2055, 2057, 2058, 2059, 2061, 2062, 2064, 2065, 2066, 2068, 2069
                dw 2070, 2072, 2073, 2074, 2076, 2077, 2078, 2080, 2081, 2082, 2084, 2085, 2086, 2088, 2089, 2090
                dw 2092, 2093, 2094, 2095, 2097, 2098, 2099, 2100, 2102, 2103, 2104, 2105, 2107, 2108, 2109, 2110
                dw 2111, 2113, 2114, 2115, 2116, 2117, 2119, 2120, 2121, 2122, 2123, 2125, 2126, 2127, 2128, 2129
                dw 2130, 2132, 2133, 2134, 2135, 2136, 2137, 2138, 2140, 2141, 2142, 2143, 2144, 2145, 2146, 2147
                dw 2148, 2150, 2151, 2152, 2153, 2154, 2155, 2156, 2157, 2158, 2159, 2160, 2161, 2162, 2164, 2165
                dw 2166, 2167, 2168, 2169, 2170, 2171, 2172, 2173, 2174, 2175, 2176, 2177, 2178, 2179, 2180, 2181
                dw 2182, 2183, 2184, 2185, 2186, 2187, 2188, 2189, 2190, 2191, 2192, 2193, 2194, 2195, 2196, 2197
                dw 2198, 2199, 2200, 2201, 2202, 2203, 2203, 2204, 2205, 2206, 2207, 2208, 2209, 2210, 2211, 2212
                dw 2213, 2214, 2215, 2216, 2217, 2217, 2218, 2219, 2220, 2221, 2222, 2223, 2224, 2225, 2226, 2226
                dw 2227, 2228, 2229, 2230, 2231, 2232, 2233, 2233, 2234, 2235, 2236, 2237, 2238, 2239, 2240, 2240
                dw 2241, 2242, 2243, 2244, 2245, 2246, 2246, 2247, 2248, 2249, 2250, 2251, 2251, 2252, 2253, 2254
                dw 2255, 2256, 2256, 2257, 2258, 2259, 2260, 2260, 2261, 2262, 2263, 2264, 2264, 2265, 2266, 2267
                dw 2268, 2268, 2269, 2270, 2271, 2272, 2272, 2273, 2274, 2275, 2276, 2276, 2277, 2278, 2279, 2279
                dw 2280, 2281, 2282, 2282, 2283, 2284, 2285, 2286, 2286, 2287, 2288, 2289, 2289, 2290, 2291, 2292
                dw 2292, 2293, 2294, 2295, 2295, 2296, 2297, 2297, 2298, 2299, 2300, 2300, 2301, 2302, 2303, 2303
                dw 2304

section .text

ZE_MAGIC        equ 0xFD2FB528
ZE_WINDOW       equ 1 << 14                 ; a match reaches 16 KiB back at most
ZE_BLOCK        equ 1 << 14                 ; a block's input
ZE_SEQ_MAX      equ 2048                    ; a block's sequences (it ends where they run out)
ZE_HASH_BITS    equ 12
ZE_CHAIN        equ 128                     ; links followed a search
ZE_LAZY         equ 32                      ; a match this long is taken without looking ahead
ZE_NEAR3        equ 1024                    ; a 3-octet match's farthest offset
ZE_HUF_MAX      equ 11                      ; the literals' longest code
ZE_SINGLE_MAX   equ 1 << 27                 ; a single segment's content at most

; a CTable: 512 u16 states (size + the cell, in symbol order), then 64 symbol transforms of 8
; octets: deltaFindState (i32), deltaNbBits (u32)
ZE_CT_TT        equ 2 * 512
ZE_CT_SIZE      equ ZE_CT_TT + 8 * 64

; The frame (rbp = rsp once it is made; every routine addresses it through rbp).
ZE_HEAD         equ 0                                   ; 4,096 u16: the chains' heads (position + 1)
ZE_PREV         equ ZE_HEAD + 2 * (1 << ZE_HASH_BITS)   ; 16,384 u16: the links
ZE_SEQ          equ ZE_PREV + 2 * ZE_WINDOW             ; 2,048 x (LL u16, ML - 3 u16, Offset_Value u32)
ZE_LIT          equ ZE_SEQ + 8 * ZE_SEQ_MAX             ; the block's literals
ZE_HCOUNT       equ ZE_LIT + ZE_BLOCK                   ; 256 u32: their counts
ZE_HLEN         equ ZE_HCOUNT + 4 * 256                 ; 256 octets: their codes' lengths
ZE_HCODE        equ ZE_HLEN + 256                       ; 256 u16: their codes
ZE_SORT         equ ZE_HCODE + 2 * 256                  ; .huffman's (count, symbol) pairs
ZE_COUNTS       equ ZE_SORT + 8 * 256                   ; .huffman's codes per length: 36 u32
ZE_WEIGHTS      equ ZE_COUNTS + 4 * 36                  ; 256 octets: the literals' weights
ZE_RANKS        equ ZE_WEIGHTS + 256                    ; 16 u32
ZE_FCOUNT_LL    equ ZE_RANKS + 4 * 16                   ; 64 u32 each: the codes' counts
ZE_FCOUNT_OF    equ ZE_FCOUNT_LL + 4 * 64
ZE_FCOUNT_ML    equ ZE_FCOUNT_OF + 4 * 64
ZE_FCOUNT_WT    equ ZE_FCOUNT_ML + 4 * 64               ; 16 u32: the weights' values' counts
ZE_NORM         equ ZE_FCOUNT_WT + 4 * 16               ; 64 i16: a distribution
ZE_CUMUL        equ ZE_NORM + 2 * 64                    ; 72 u16 (.build_ctable)
ZE_SPREAD       equ ZE_CUMUL + 2 * 72                   ; 512 octets (.build_ctable)
ZE_CT_LL        equ ZE_SPREAD + 512                     ; the CTables
ZE_CT_OF        equ ZE_CT_LL + ZE_CT_SIZE
ZE_CT_ML        equ ZE_CT_OF + ZE_CT_SIZE
ZE_CT_WT        equ ZE_CT_ML + ZE_CT_SIZE
ZE_NCOUNT       equ ZE_CT_WT + ZE_CT_SIZE               ; 128 octets: a description being sized
ZE_DESC_LL      equ ZE_NCOUNT + 128                     ; 128 octets each: the descriptions sent
ZE_DESC_OF      equ ZE_DESC_LL + 128
ZE_DESC_ML      equ ZE_DESC_OF + 128
ZE_HDESC        equ ZE_DESC_ML + 128                    ; 272 octets: the Huffman tree's description
ZE_IN           equ ZE_HDESC + 272                      ; the input
ZE_LENGTH       equ ZE_IN + 8                           ; its octets
ZE_OUT          equ ZE_LENGTH + 8                       ; the output's start
ZE_POS          equ ZE_OUT + 8                          ; the next block's first octet
ZE_BLOCK_START  equ ZE_POS + 8
ZE_BLOCK_END    equ ZE_BLOCK_START + 8
ZE_BLOCK_OUT    equ ZE_BLOCK_END + 8                    ; the block's header's place
ZE_LIT_START    equ ZE_BLOCK_OUT + 8                    ; the pending literals' first octet
ZE_NSEQ         equ ZE_LIT_START + 8
ZE_NLIT         equ ZE_NSEQ + 8
ZE_REP          equ ZE_NLIT + 8                         ; 3 u64: the decoder's repeat offsets
ZE_REP_SAVE     equ ZE_REP + 24                         ; 3 u64: as the block started
ZE_MATCH        equ ZE_REP_SAVE + 24                    ; .parse_block: the match pending
ZE_MATCH_DIST   equ ZE_MATCH + 8
ZE_RUN_END      equ ZE_MATCH_DIST + 8
ZE_MATCH_GAIN   equ ZE_RUN_END + 8                      ;  the pending match's gain, + a literal's
ZE_GAIN         equ ZE_MATCH_GAIN + 8                   ; .find: the match's gain
ZE_C_LL         equ ZE_GAIN + 8                         ; .seq_codes: a sequence's codes
ZE_C_ML         equ ZE_C_LL + 8
ZE_C_OF         equ ZE_C_ML + 8
ZE_LOG_LL       equ ZE_C_OF + 8                         ; 3 u64 each by kind (LL, OF, ML):
ZE_MODE_LL      equ ZE_LOG_LL + 24                      ;  the table's log, its mode, its
ZE_DLEN_LL      equ ZE_MODE_LL + 24                     ;  description's octets
ZE_DEF_NORM     equ ZE_DLEN_LL + 24                     ; .choose_table: the predefined distribution
ZE_DEF_INFO     equ ZE_DEF_NORM + 8                     ;  its symbols | its log << 8
ZE_BEST         equ ZE_DEF_INFO + 8                     ;  the cheapest so far
ZE_FSE_LOG      equ ZE_BEST + 8                         ;  the FSE candidate's log
ZE_FSE_DLEN     equ ZE_FSE_LOG + 8                      ;  its description's octets
ZE_HUF_LOG      equ ZE_FSE_DLEN + 8                     ; the literals' longest code
ZE_MAXSYM       equ ZE_HUF_LOG + 8                      ; their highest symbol
ZE_HDLEN        equ ZE_MAXSYM + 8                       ; the tree description's octets
ZE_WT_LOG       equ ZE_HDLEN + 8                        ; the weights' table's log
ZE_NSTREAMS     equ ZE_WT_LOG + 8                       ; 1 or 4
ZE_SEG          equ ZE_NSTREAMS + 8                     ; a stream's literals (four: the first three)
ZE_SIZES        equ ZE_SEG + 8                          ; 4 u64: the streams' octets
ZE_BMAX         equ ZE_SIZES + 32                       ; Block_Maximum_Size of this frame
ZE_RAW_HEADER   equ ZE_BMAX + 8                         ; the raw block just written (its header), or 0
ZE_FRAME_HEADER equ ZE_RAW_HEADER + 8                   ; 16 octets: the frame header, built
ZE_FRAME        equ (ZE_FRAME_HEADER + 16 + 15) / 16 * 16 + 8  ; (six pushes + this: rsp 16-aligned)

; ZE_PUT value, n: the low n bits of value added above the bit writer's bits (r8 the container,
; r9 its bit count, 63 at most between flushes). value: a 64-bit register other than rax and rcx;
; n: a 32-bit register other than eax and ecx, or an immediate, 0 to 32. Clobbers rax, rcx.
%macro ZE_PUT 2
    mov     ecx, %2
    mov     eax, 1
    shl     rax, cl
    dec     rax
    and     rax, %1
    mov     ecx, r9d
    shl     rax, cl
    or      r8, rax
    add     r9d, %2
%endmacro

; ZE_ENCODE state, ctable, symbol: FSE_encodeSymbol - the state's low nbBitsOut bits put
; (nbBitsOut = (state + deltaNbBits) >> 16), then state = states[(state >> nbBitsOut) +
; deltaFindState]. state: a 64-bit register (a value in [size, 2 size)); ctable: a frame offset;
; symbol: a 64-bit register other than rax, rcx, rdx. Clobbers rax, rcx, rdx.
%macro ZE_ENCODE 3
    mov     edx, [rbp + %2 + ZE_CT_TT + %3 * 8 + 4]
    add     rdx, %1
    shr     rdx, 16
    ZE_PUT  %1, edx
    mov     ecx, edx
    mov     rax, %1
    shr     rax, cl
    movsxd  rdx, dword [rbp + %2 + ZE_CT_TT + %3 * 8]
    add     rax, rdx
    movzx   %1, word [rbp + %2 + rax * 2]
%endmacro

; ZE_INIT2 state, ctable, symbol: FSE_initCState2 - the state the symbol's smallest value leads
; to, so coding it costs nothing (the first symbol coded is the last the decoder reads). The
; operands as ZE_ENCODE's. Clobbers rax, rcx, rdx.
%macro ZE_INIT2 3
    mov     edx, [rbp + %2 + ZE_CT_TT + %3 * 8 + 4]
    lea     rax, [rdx + 0x8000]
    shr     rax, 16                         ; nbBitsOut
    mov     rcx, rax
    shl     rax, 16
    sub     rax, rdx
    shr     rax, cl
    movsxd  rdx, dword [rbp + %2 + ZE_CT_TT + %3 * 8]
    add     rax, rdx
    movzx   %1, word [rbp + %2 + rax * 2]
%endmacro

; -----------------------------------------------------------------------------
; ha_zstd_compress: rdi = out, rsi = its capacity, rdx = the input, rcx = its octets -> rax = the
;   octets of a Zstandard frame of it, or -2 when that does not fit capacity (out's octets then
;   unspecified). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_zstd_compress:function hidden (ha_zstd_compress.end - ha_zstd_compress)
align 16
ha_zstd_compress:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    HA_STACK_DOWN ZE_FRAME, rax             ; (past many pages: probed on the way down)
    mov     rbp, rsp
    mov     [rbp + ZE_OUT], rdi
    mov     r12, rdi                        ; the output's cursor
    lea     r13, [rdi + rsi]                ; its end
    mov     [rbp + ZE_IN], rdx
    mov     [rbp + ZE_LENGTH], rcx
    ; ---- the frame header (6 to 14 octets), built in the frame, then its own octets checked
    ; against the room: the magic, the descriptor, a window past 2^27, the content size
    lea     r8, [rbp + ZE_FRAME_HEADER]
    mov     dword [r8], ZE_MAGIC
    lea     rdi, [r8 + 5]
    mov     edx, 1 << 17                    ; Block_Maximum_Size: min(the window, 128 KiB)
    cmp     rcx, rdx
    cmovb   edx, ecx
    mov     [rbp + ZE_BMAX], rdx
    xor     eax, eax                        ; the descriptor
    cmp     rcx, ZE_SINGLE_MAX
    ja      .windowed
    or      eax, 0x20                       ; Single_Segment_Flag: the window is the content
    cmp     rcx, 255
    ja      .fcs_wide
    mov     [rdi], cl                       ; Frame_Content_Size_Flag 0: one octet
    inc     rdi
    jmp     .fcs_done
.windowed:
    mov     byte [rdi], (14 - 10) << 3      ; Window_Descriptor: 2^14 (the matcher's window)
    inc     rdi
    mov     qword [rbp + ZE_BMAX], ZE_WINDOW
.fcs_wide:
    lea     rdx, [rcx - 256]
    cmp     rdx, 0xFFFF
    ja      .fcs_four
    or      eax, 1 << 6                     ; 2 octets: the size less 256
    mov     [rdi], dx
    add     rdi, 2
    jmp     .fcs_done
.fcs_four:
    mov     rdx, rcx
    shr     rdx, 32
    jnz     .fcs_eight
    or      eax, 2 << 6
    mov     [rdi], ecx
    add     rdi, 4
    jmp     .fcs_done
.fcs_eight:
    or      eax, 3 << 6
    mov     [rdi], rcx
    add     rdi, 8
.fcs_done:
    mov     [r8 + 4], al
    mov     rcx, rdi
    sub     rcx, r8                         ; the header's octets
    lea     rax, [r12 + rcx]
    cmp     rax, r13
    ja      .full
    mov     rsi, r8
    mov     rdi, r12
    rep     movsb
    mov     r12, rdi
    ; ---- the chains empty; the decoder's repeat offsets as a frame starts
    lea     rdi, [rbp + ZE_HEAD]
    xor     eax, eax
    mov     ecx, (ZE_SEQ - ZE_HEAD) / 8
    rep     stosq
    mov     qword [rbp + ZE_REP], 1
    mov     qword [rbp + ZE_REP + 8], 4
    mov     qword [rbp + ZE_REP + 16], 8
    mov     qword [rbp + ZE_POS], 0
    mov     qword [rbp + ZE_RAW_HEADER], 0
    cmp     qword [rbp + ZE_LENGTH], 0
    jne     .block
    ; nothing: one empty raw block, the last
    lea     rax, [r12 + 3]
    cmp     rax, r13
    ja      .full
    mov     word [r12], 1                   ; Last_Block, Raw_Block, Block_Size 0
    mov     byte [r12 + 2], 0
    mov     r12, rax
    jmp     .sent

.block:
    mov     rax, [rbp + ZE_POS]
    mov     [rbp + ZE_BLOCK_START], rax
    mov     rcx, [rbp + ZE_LENGTH]
    sub     rcx, rax
    mov     edx, ZE_BLOCK
    cmp     rcx, rdx
    cmova   rcx, rdx
    add     rcx, rax
    mov     [rbp + ZE_BLOCK_END], rcx       ; (the parse may end it sooner)
    call    .uniform
    jnc     .rle_block
    mov     rax, [rbp + ZE_REP]             ; the repeat offsets as the block starts
    mov     [rbp + ZE_REP_SAVE], rax
    mov     rax, [rbp + ZE_REP + 8]
    mov     [rbp + ZE_REP_SAVE + 8], rax
    mov     rax, [rbp + ZE_REP + 16]
    mov     [rbp + ZE_REP_SAVE + 16], rax
    call    .parse_block
    ; ---- the compressed form after its header's room: the literals, the sequences
    mov     [rbp + ZE_BLOCK_OUT], r12
    lea     rax, [r12 + 3]
    cmp     rax, r13
    ja      .raw_restored
    mov     r12, rax
    call    .literals_section
    jc      .raw_restored
    call    .sequences_section
    jc      .raw_restored
    mov     rax, r12
    sub     rax, [rbp + ZE_BLOCK_OUT]
    sub     rax, 3                          ; its content
    mov     rcx, [rbp + ZE_BLOCK_END]
    sub     rcx, [rbp + ZE_BLOCK_START]     ; the raw form's
    cmp     rax, rcx
    jae     .raw_restored
    shl     eax, 3
    or      eax, 2 << 1                     ; Compressed_Block
    call    .last_flag
    mov     rdx, [rbp + ZE_BLOCK_OUT]
    mov     [rdx], ax
    shr     eax, 16
    mov     [rdx + 2], al
    mov     qword [rbp + ZE_RAW_HEADER], 0
    jmp     .block_next
.raw_restored:
    ; raw: the decoder's repeat offsets stay as they were (a raw block moves none)
    mov     rax, [rbp + ZE_REP_SAVE]
    mov     [rbp + ZE_REP], rax
    mov     rax, [rbp + ZE_REP_SAVE + 8]
    mov     [rbp + ZE_REP + 8], rax
    mov     rax, [rbp + ZE_REP_SAVE + 16]
    mov     [rbp + ZE_REP + 16], rax
    mov     r12, [rbp + ZE_BLOCK_OUT]
    mov     rcx, [rbp + ZE_BLOCK_END]
    sub     rcx, [rbp + ZE_BLOCK_START]
    ; a raw block just before it, ending here, with room for both: one block of the two
    mov     r8, [rbp + ZE_RAW_HEADER]
    test    r8, r8
    jz      .raw_new
    movzx   eax, word [r8]
    movzx   edx, byte [r8 + 2]
    shl     edx, 16
    or      eax, edx
    shr     eax, 3                          ; its Block_Size
    add     eax, ecx
    cmp     rax, [rbp + ZE_BMAX]
    ja      .raw_new
    lea     rdx, [r12 + rcx]
    cmp     rdx, r13
    ja      .full
    shl     eax, 3
    call    .last_flag
    mov     [r8], ax
    shr     eax, 16
    mov     [r8 + 2], al
    jmp     .raw_content
.raw_new:
    lea     rax, [r12 + rcx + 3]
    cmp     rax, r13
    ja      .full
    mov     [rbp + ZE_RAW_HEADER], r12
    mov     eax, ecx
    shl     eax, 3                          ; Raw_Block (0), Block_Size
    call    .last_flag
    mov     [r12], ax
    shr     eax, 16
    mov     [r12 + 2], al
    add     r12, 3
.raw_content:
    mov     rsi, [rbp + ZE_IN]
    add     rsi, [rbp + ZE_BLOCK_START]
    mov     rdi, r12
    rep     movsb
    mov     r12, rdi
    jmp     .block_next
.rle_block:
    ; RLE_Block: its octet, Block_Size times (its positions are not linked: a later match finds
    ; nothing there, which costs ratio only)
    lea     rax, [r12 + 4]
    cmp     rax, r13
    ja      .full
    mov     qword [rbp + ZE_RAW_HEADER], 0
    mov     rcx, [rbp + ZE_BLOCK_END]
    sub     rcx, [rbp + ZE_BLOCK_START]
    mov     eax, ecx
    shl     eax, 3
    or      eax, 1 << 1
    call    .last_flag
    mov     [r12], ax
    shr     eax, 16
    mov     [r12 + 2], al
    mov     rsi, [rbp + ZE_IN]
    add     rsi, [rbp + ZE_BLOCK_START]
    movzx   eax, byte [rsi]
    mov     [r12 + 3], al
    add     r12, 4
.block_next:
    mov     rax, [rbp + ZE_BLOCK_END]
    mov     [rbp + ZE_POS], rax
    cmp     rax, [rbp + ZE_LENGTH]
    jb      .block
.sent:
    mov     rax, r12
    sub     rax, [rbp + ZE_OUT]
    jmp     .done
.full:
    mov     rax, -2
.done:
    lea     rsp, [rbp + ZE_FRAME]
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .last_flag: eax = a block header -> eax with Last_Block set when the block ends the input.
; Clobbers rdx (rcx is kept: the raw block's copy counts on it).
.last_flag:
    mov     rdx, [rbp + ZE_BLOCK_END]
    cmp     rdx, [rbp + ZE_LENGTH]
    jne     .last_not
    or      eax, 1
.last_not:
    ret

; .uniform: -> CF clear when the block [ZE_BLOCK_START, ZE_BLOCK_END) is 2 octets or more, all
; one value (an RLE block: 4 octets), ZE_BLOCK_END then moved on while the octet repeats, to
; Block_Maximum_Size. Clobbers rax, rcx, rdx, rsi, r8.
.uniform:
    mov     rsi, [rbp + ZE_IN]
    mov     rcx, [rbp + ZE_BLOCK_START]
    mov     rdx, [rbp + ZE_BLOCK_END]
    lea     rax, [rcx + 2]
    cmp     rax, rdx
    ja      .uniform_not
    movzx   eax, byte [rsi + rcx]
.uniform_next:
    inc     rcx
    cmp     rcx, rdx
    jae     .uniform_yes
    cmp     al, [rsi + rcx]
    je      .uniform_next
.uniform_not:
    stc
    ret
.uniform_yes:
    mov     r8, [rbp + ZE_BLOCK_START]
    add     r8, [rbp + ZE_BMAX]
    cmp     r8, [rbp + ZE_LENGTH]
    cmova   r8, [rbp + ZE_LENGTH]           ; how far it may go
.uniform_more:
    cmp     rcx, r8
    jae     .uniform_end
    cmp     al, [rsi + rcx]
    jne     .uniform_end
    inc     rcx
    jmp     .uniform_more
.uniform_end:
    mov     [rbp + ZE_BLOCK_END], rcx
    clc
    ret

; -----------------------------------------------------------------------------
; .parse_block: the LZ77 parse of [ZE_BLOCK_START, ZE_BLOCK_END) -> ZE_NSEQ sequences in ZE_SEQ,
;   ZE_NLIT literals in ZE_LIT (the sequences', then the block's last ones), ZE_REP the decoder's
;   repeat offsets after them, ZE_BLOCK_END moved down to where the parse stopped when the
;   sequences ran out. Every position parsed is linked into the chains (later blocks match into
;   this one). Clobbers rax, rbx, rcx, rdx, rsi, rdi, r8-r11, r14.
; -----------------------------------------------------------------------------
.parse_block:
    mov     r14, [rbp + ZE_BLOCK_START]
    mov     [rbp + ZE_LIT_START], r14
    xor     eax, eax
    mov     [rbp + ZE_NSEQ], rax
    mov     [rbp + ZE_NLIT], rax
.pb_next:
    cmp     r14, [rbp + ZE_BLOCK_END]
    jae     .pb_end
    cmp     qword [rbp + ZE_NSEQ], ZE_SEQ_MAX
    jae     .pb_cut
    mov     rdi, r14
    call    .find
    cmp     eax, 3
    jb      .pb_literal
    mov     [rbp + ZE_MATCH], rax
    mov     [rbp + ZE_MATCH_DIST], rdx
    cmp     eax, ZE_LAZY
    jae     .pb_take
    ; one step of lazy matching: the next position's match, when its gain beats this one's by
    ; more than the literal it costs (4), makes this octet a literal
    mov     rax, [rbp + ZE_GAIN]
    add     rax, 4
    mov     [rbp + ZE_MATCH_GAIN], rax
    mov     rdi, r14
    call    .insert
    lea     rdi, [r14 + 1]
    call    .find
    cmp     eax, 3
    jb      .pb_kept
    mov     rcx, [rbp + ZE_GAIN]
    cmp     rcx, [rbp + ZE_MATCH_GAIN]
    jle     .pb_kept
    mov     [rbp + ZE_MATCH], rax
    mov     [rbp + ZE_MATCH_DIST], rdx
    inc     r14
    jmp     .pb_take
.pb_kept:
    call    .sequence                       ; (its first position already linked)
    mov     rax, [rbp + ZE_MATCH]
    add     rax, r14
    mov     [rbp + ZE_RUN_END], rax
    inc     r14
    jmp     .pb_run
.pb_take:
    call    .sequence
    mov     rax, [rbp + ZE_MATCH]
    add     rax, r14
    mov     [rbp + ZE_RUN_END], rax
.pb_run:
    cmp     r14, [rbp + ZE_RUN_END]
    jae     .pb_run_done
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .pb_run
.pb_run_done:
    mov     [rbp + ZE_LIT_START], r14
    jmp     .pb_next
.pb_literal:
    mov     rdi, r14
    call    .insert
    inc     r14
    jmp     .pb_next
.pb_cut:
    mov     [rbp + ZE_BLOCK_END], r14
.pb_end:
    ; the block's last literals: no sequence takes them
    mov     rsi, [rbp + ZE_IN]
    add     rsi, [rbp + ZE_LIT_START]
    mov     rcx, [rbp + ZE_BLOCK_END]
    sub     rcx, [rbp + ZE_LIT_START]
    lea     rdi, [rbp + ZE_LIT]
    add     rdi, [rbp + ZE_NLIT]
    add     [rbp + ZE_NLIT], rcx
    rep     movsb
    ret

; .sequence: the literals from ZE_LIT_START to r14 and the match there (ZE_MATCH octets,
;   ZE_MATCH_DIST back) as the next sequence: the literals appended to ZE_LIT; Offset_Value 1-3
;   when the decoder's repeat offsets name the offset (with literals: the first, second, third;
;   with none: the second, the third, the first less 1), else the offset + 3; the repeat offsets
;   moved as RFC 8878 3.1.1.5 moves them. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
.sequence:
    mov     rsi, [rbp + ZE_IN]
    add     rsi, [rbp + ZE_LIT_START]
    mov     r8, r14
    sub     r8, [rbp + ZE_LIT_START]        ; the literal length
    mov     rcx, r8
    lea     rdi, [rbp + ZE_LIT]
    add     rdi, [rbp + ZE_NLIT]
    add     [rbp + ZE_NLIT], rcx
    rep     movsb
    mov     rdx, [rbp + ZE_MATCH_DIST]      ; the offset
    mov     r9, [rbp + ZE_REP]
    mov     r10, [rbp + ZE_REP + 8]
    mov     r11, [rbp + ZE_REP + 16]
    test    r8, r8
    jz      .sq_no_literals
    cmp     rdx, r9
    je      .ov_first
    cmp     rdx, r10
    je      .ov_second
    cmp     rdx, r11
    je      .ov_third
    jmp     .ov_new
.sq_no_literals:
    cmp     rdx, r10
    je      .ov_swap
    cmp     rdx, r11
    je      .ov_third_shifted
    lea     rax, [r9 - 1]
    cmp     rdx, rax
    je      .ov_first_less
.ov_new:
    lea     eax, [rdx + 3]                  ; a new offset: the history shifts
    mov     [rbp + ZE_REP + 16], r10
    mov     [rbp + ZE_REP + 8], r9
    mov     [rbp + ZE_REP], rdx
    jmp     .ov_store
.ov_first:                                  ; Repeated_Offset1: nothing moves
    mov     eax, 1
    jmp     .ov_store
.ov_second:                                 ; Repeated_Offset2 (value 2): the first two swap
    mov     eax, 2
    jmp     .ov_swap_store
.ov_swap:                                   ; no literals, value 1 names the second: they swap
    mov     eax, 1
.ov_swap_store:
    mov     [rbp + ZE_REP], r10
    mov     [rbp + ZE_REP + 8], r9
    jmp     .ov_store
.ov_third:                                  ; Repeated_Offset3 (value 3): to the front
    mov     eax, 3
    jmp     .ov_rotate
.ov_third_shifted:                          ; no literals, value 2 names the third
    mov     eax, 2
.ov_rotate:
    mov     [rbp + ZE_REP], r11
    mov     [rbp + ZE_REP + 8], r9
    mov     [rbp + ZE_REP + 16], r10
    jmp     .ov_store
.ov_first_less:                             ; no literals, value 3: the first less 1, in front
    mov     eax, 3
    mov     [rbp + ZE_REP], rdx
    mov     [rbp + ZE_REP + 8], r9
    mov     [rbp + ZE_REP + 16], r10
.ov_store:
    mov     rcx, [rbp + ZE_NSEQ]
    mov     [rbp + ZE_SEQ + rcx * 8], r8w   ; the literal length (a block's: 16 KiB at most)
    mov     rdx, [rbp + ZE_MATCH]
    sub     edx, 3
    mov     [rbp + ZE_SEQ + rcx * 8 + 2], dx
    mov     [rbp + ZE_SEQ + rcx * 8 + 4], eax
    inc     qword [rbp + ZE_NSEQ]
    ret

; .hash: rsi = the input, rdi = a position with 3 octets -> eax = their hash (12 bits).
; Clobbers rax, rcx.
.hash:
    movzx   eax, word [rsi + rdi]
    movzx   ecx, byte [rsi + rdi + 2]
    shl     ecx, 16
    or      eax, ecx
    imul    eax, eax, 0x9E3779B1
    shr     eax, 32 - ZE_HASH_BITS
    ret

; .insert: rdi = a position, linked at its hash's head (none without 3 octets from it).
; Clobbers rax, rcx, rdx, rsi.
.insert:
    lea     rax, [rdi + 3]
    cmp     rax, [rbp + ZE_LENGTH]
    ja      .insert_none
    mov     rsi, [rbp + ZE_IN]
    call    .hash
    movzx   ecx, word [rbp + ZE_HEAD + rax * 2]
    mov     edx, edi
    and     edx, ZE_WINDOW - 1
    mov     [rbp + ZE_PREV + rdx * 2], cx
    lea     ecx, [rdi + 1]
    mov     [rbp + ZE_HEAD + rax * 2], cx
.insert_none:
    ret

; .find: rdi = a position -> eax = the best match there within the block (3 octets or more; 0:
;   none), edx = its offset, ZE_GAIN its gain: 4 x its length less the bits of the Offset_Value
;   it would take (.find_consider; the larger wins, the first of equals). The decoder's repeat
;   offsets first (and the first less 1 when no literal precedes the position), then the chain
;   from the newest link (positions kept as their low 16 bits + 1), stopped past the window,
;   past the input's start or where it stops going back, 128 links; a 3-octet match from the
;   chain only within 1 KiB; a match reaching the block's end ends the search. Clobbers rax, rcx,
;   rdx, rsi, r8-r11.
.find:
    xor     eax, eax
    mov     r8, [rbp + ZE_BLOCK_END]
    sub     r8, rdi                         ; the longest it may be
    cmp     r8, 3
    jb      .find_none
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rsi, [rbp + ZE_IN]
    lea     r13, [rsi + rdi]                ; the position's octets
    xor     r9d, r9d                        ; the best length
    xor     r10d, r10d                      ; its offset
    mov     r14, -(1 << 30)                 ; its gain
    xor     r15d, r15d                      ; the repeat offset tried
.find_rep:
    cmp     r15d, 3
    jb      .find_rep_have
    cmp     rdi, [rbp + ZE_LIT_START]
    jne     .find_chain                     ; (the first less 1: only with no literals)
    mov     r11, [rbp + ZE_REP]
    dec     r11
    jmp     .find_rep_try
.find_rep_have:
    mov     r11, [rbp + ZE_REP + r15 * 8]
.find_rep_try:
    test    r11, r11
    jz      .find_rep_next
    cmp     r11, rdi
    ja      .find_rep_next                  ; before the input's start
    mov     r12, r13
    sub     r12, r11
    call    .compare_at
    cmp     eax, 3
    jb      .find_rep_next
    call    .find_consider
    cmp     rax, r8
    jae     .find_end                       ; as long as it can be: nothing cheaper follows
.find_rep_next:
    inc     r15d
    cmp     r15d, 4
    jb      .find_rep
.find_chain:
    call    .hash
    movzx   ecx, word [rbp + ZE_HEAD + rax * 2]
    mov     ebx, ZE_CHAIN
    xor     r11d, r11d                      ; the last offset tried (they only grow)
.find_link:
    test    ecx, ecx
    jz      .find_end
    lea     eax, [rdi + 1]
    sub     eax, ecx
    and     eax, 0xFFFF                     ; the link's offset
    jz      .find_end
    cmp     eax, r11d
    jbe     .find_end                       ; the chain stopped going back
    cmp     eax, ZE_WINDOW
    ja      .find_end
    cmp     rax, rdi
    ja      .find_end
    mov     r11d, eax
    mov     r12, r13
    sub     r12, r11
    call    .compare_at
    cmp     eax, 3
    jb      .find_follow
    ja      .find_gain
    cmp     r11d, ZE_NEAR3
    ja      .find_follow
.find_gain:
    call    .find_consider
    cmp     rax, r8
    jae     .find_end
.find_follow:
    dec     ebx
    jz      .find_end
    mov     rax, rdi
    sub     rax, r11                        ; the candidate's position: its link
    and     eax, ZE_WINDOW - 1
    movzx   ecx, word [rbp + ZE_PREV + rax * 2]
    jmp     .find_link
.find_end:
    xor     eax, eax
    cmp     r9d, 3
    jb      .find_popped
    mov     eax, r9d
    mov     rdx, r10
    mov     [rbp + ZE_GAIN], r14
.find_popped:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
.find_none:
    ret

; .find_consider: eax = a candidate's length, r11 = its offset, rdi = its position -> the best
; (r9d its length, r10 its offset, r14 its gain) replaced when this one's gain is larger. The
; gain: 4 x the length less highbit(Offset_Value), the value .sequence would give it (1-3 for
; the repeat offsets the decoder names there, else the offset + 3). Keeps rax; clobbers rcx, rdx.
.find_consider:
    push    rax
    mov     rdx, [rbp + ZE_REP]
    cmp     rdi, [rbp + ZE_LIT_START]
    je      .fc_none_before
    mov     ecx, 1
    cmp     r11, rdx
    je      .fc_value
    mov     ecx, 2
    cmp     r11, [rbp + ZE_REP + 8]
    je      .fc_value
    mov     ecx, 3
    cmp     r11, [rbp + ZE_REP + 16]
    je      .fc_value
    jmp     .fc_new
.fc_none_before:
    mov     ecx, 1
    cmp     r11, [rbp + ZE_REP + 8]
    je      .fc_value
    mov     ecx, 2
    cmp     r11, [rbp + ZE_REP + 16]
    je      .fc_value
    mov     ecx, 3
    dec     rdx
    cmp     r11, rdx
    je      .fc_value
.fc_new:
    lea     rcx, [r11 + 3]
.fc_value:
    bsr     rcx, rcx                        ; the Offset_Value's bits (its code)
    pop     rax
    lea     edx, [rax * 4]
    sub     edx, ecx
    movsxd  rdx, edx                        ; the gain
    cmp     rdx, r14
    jle     .fc_done
    mov     r14, rdx
    mov     r9d, eax
    mov     r10, r11
.fc_done:
    ret

; .compare_at: r12 = a match's source octets, r13 = the position's, r8 = the longest -> eax = the
; octets they share (8 a step while 8 remain within r8: both lie inside the input). Clobbers rax,
; rcx.
.compare_at:
    xor     eax, eax
.ca_step:
    lea     rcx, [rax + 8]
    cmp     rcx, r8
    ja      .ca_tail
    mov     rcx, [r12 + rax]
    xor     rcx, [r13 + rax]
    jnz     .ca_differs
    add     eax, 8
    jmp     .ca_step
.ca_differs:
    bsf     rcx, rcx
    shr     ecx, 3
    add     eax, ecx
    ret
.ca_tail:
    cmp     rax, r8
    jae     .ca_done
    movzx   ecx, byte [r12 + rax]
    cmp     cl, [r13 + rax]
    jne     .ca_done
    inc     eax
    jmp     .ca_tail
.ca_done:
    ret

; -----------------------------------------------------------------------------
; .literals_section: the block's ZE_NLIT literals (ZE_LIT) as its Literals_Section at r12 -> r12
;   past it, CF clear; CF set when the output is full. Raw with none; RLE when one octet
;   repeats; else Huffman-coded when that is smaller than raw, else raw. Clobbers rax, rbx, rcx,
;   rdx, rsi, rdi, r8-r11, r14, r15.
; -----------------------------------------------------------------------------
.literals_section:
    mov     r14, [rbp + ZE_NLIT]
    test    r14, r14
    jz      .ls_raw
    lea     rdi, [rbp + ZE_HCOUNT]
    xor     eax, eax
    mov     ecx, 256
    rep     stosd
    xor     ecx, ecx
.ls_count:
    movzx   eax, byte [rbp + ZE_LIT + rcx]
    inc     dword [rbp + ZE_HCOUNT + rax * 4]
    inc     rcx
    cmp     rcx, r14
    jb      .ls_count
    xor     ecx, ecx
    xor     edx, edx                        ; the symbols used
.ls_used:
    cmp     dword [rbp + ZE_HCOUNT + rcx * 4], 0
    je      .ls_used_next
    inc     edx
    mov     [rbp + ZE_MAXSYM], rcx
.ls_used_next:
    inc     ecx
    cmp     ecx, 256
    jb      .ls_used
    cmp     edx, 1
    je      .ls_rle
    ; ---- the code: lengths of 11 bits at most, the longest the table's log; weights (log + 1 -
    ; length, 0 unused); codes as the decoder's table lays them (4.2.1: ranks from weight 1 up,
    ; symbols in order within a rank, 2^(w-1) entries each: code = first entry >> (w - 1))
    lea     rdi, [rbp + ZE_HCOUNT]
    mov     esi, 256
    mov     edx, ZE_HUF_MAX
    lea     rcx, [rbp + ZE_HLEN]
    call    .huffman
    xor     ecx, ecx
    xor     eax, eax
.ls_longest:
    movzx   edx, byte [rbp + ZE_HLEN + rcx]
    cmp     edx, eax
    cmova   eax, edx
    inc     ecx
    cmp     ecx, 256
    jb      .ls_longest
    mov     [rbp + ZE_HUF_LOG], rax
    xor     ecx, ecx
.ls_weight:
    movzx   edx, byte [rbp + ZE_HLEN + rcx]
    test    edx, edx
    jz      .ls_weight_set
    neg     edx
    lea     edx, [rdx + rax + 1]
.ls_weight_set:
    mov     [rbp + ZE_WEIGHTS + rcx], dl
    inc     ecx
    cmp     ecx, 256
    jb      .ls_weight
    lea     rdi, [rbp + ZE_RANKS]
    xor     eax, eax
    mov     ecx, 16
    rep     stosd
    xor     ecx, ecx
.ls_rank_count:
    movzx   eax, byte [rbp + ZE_WEIGHTS + rcx]
    inc     dword [rbp + ZE_RANKS + rax * 4]
    inc     ecx
    cmp     ecx, 256
    jb      .ls_rank_count
    xor     edx, edx
    mov     ecx, 1
.ls_rank_start:
    mov     eax, [rbp + ZE_RANKS + rcx * 4]
    mov     [rbp + ZE_RANKS + rcx * 4], edx
    dec     ecx
    shl     eax, cl
    inc     ecx
    add     edx, eax
    inc     ecx
    cmp     ecx, ZE_HUF_MAX
    jbe     .ls_rank_start
    xor     esi, esi
.ls_code:
    movzx   ecx, byte [rbp + ZE_WEIGHTS + rsi]
    test    ecx, ecx
    jz      .ls_code_next
    mov     eax, [rbp + ZE_RANKS + rcx * 4]
    mov     edx, 1
    dec     ecx
    shl     edx, cl
    add     [rbp + ZE_RANKS + rcx * 4 + 4], edx
    shr     eax, cl
    mov     [rbp + ZE_HCODE + rsi * 2], ax
.ls_code_next:
    inc     esi
    cmp     esi, 256
    jb      .ls_code
    call    .huf_describe                   ; -> ZE_HDESC, ZE_HDLEN
    jc      .ls_raw
    ; ---- one stream when its sizes fit 10 bits; else four
    lea     rsi, [rbp + ZE_LIT]
    mov     rdx, r14
    call    .stream_size
    mov     [rbp + ZE_SIZES], rax
    add     rax, [rbp + ZE_HDLEN]           ; the compressed size
    cmp     r14, 1023
    ja      .ls_four
    cmp     rax, 1023
    ja      .ls_four
    mov     qword [rbp + ZE_NSTREAMS], 1
    mov     r15, rax
    mov     ebx, 3                          ; the header's octets (Size_Format 0)
    jmp     .ls_sized
.ls_four:
    cmp     r14, 6
    jb      .ls_raw                         ; (four streams need 6 literals)
    mov     qword [rbp + ZE_NSTREAMS], 4
    lea     rax, [r14 + 3]
    shr     rax, 2
    mov     [rbp + ZE_SEG], rax
    mov     r15, [rbp + ZE_HDLEN]
    add     r15, 6                          ; the jump table
    xor     ebx, ebx
.ls_four_sizes:
    mov     rdx, [rbp + ZE_SEG]
    mov     rsi, rdx
    imul    rsi, rbx
    cmp     ebx, 3
    jne     .ls_four_count
    mov     rdx, r14
    sub     rdx, rsi                        ; the last: the rest
.ls_four_count:
    lea     rax, [rbp + ZE_LIT]
    add     rsi, rax
    call    .stream_size
    mov     [rbp + ZE_SIZES + rbx * 8], rax
    add     r15, rax
    inc     ebx
    cmp     ebx, 4
    jb      .ls_four_sizes
    mov     ebx, 3                          ; Size_Format 1: 10-bit sizes
    cmp     r14, 1023
    ja      .ls_four_wide
    cmp     r15, 1023
    jbe     .ls_sized
.ls_four_wide:
    mov     ebx, 4                          ; Size_Format 2: 14-bit
    cmp     r14, 16383
    ja      .ls_four_widest
    cmp     r15, 16383
    jbe     .ls_sized
.ls_four_widest:
    mov     ebx, 5                          ; Size_Format 3: 18-bit
.ls_sized:
    ; Huffman only when smaller than raw (its header 1, 2 or 3 octets)
    lea     rax, [r15 + rbx]
    mov     rcx, r14
    inc     rcx
    cmp     r14, 32
    jb      .ls_raw_sized
    inc     rcx
    cmp     r14, 4096
    jb      .ls_raw_sized
    inc     rcx
.ls_raw_sized:
    cmp     rax, rcx
    jae     .ls_raw
    lea     rcx, [r12 + rax]
    cmp     rcx, r13
    ja      .ls_full
    ; the header: type 2, Size_Format, Regenerated_Size, Compressed_Size
    mov     rax, r14
    shl     rax, 4
    or      eax, 2
    mov     rdx, r15
    cmp     ebx, 4
    je      .ls_header4
    ja      .ls_header5
    shl     rdx, 14
    or      rax, rdx
    cmp     qword [rbp + ZE_NSTREAMS], 1
    je      .ls_header_put
    or      eax, 1 << 2
    jmp     .ls_header_put
.ls_header4:
    shl     rdx, 18
    or      rax, rdx
    or      eax, 2 << 2
    jmp     .ls_header_put
.ls_header5:
    shl     rdx, 22
    or      rax, rdx
    or      rax, 3 << 2                     ; (rax, not eax: this header is 40 bits, and a 32-bit
                                            ;  write would clear Compressed_Size's top 8 - the
                                            ;  bug a block of 16,384 literals once met)
.ls_header_put:
    mov     ecx, ebx                        ; its 3 to 5 octets, one by one (the room counted
.ls_header_octet:                           ;  is the section's, which may end within 8)
    mov     [r12], al
    inc     r12
    shr     rax, 8
    dec     ecx
    jnz     .ls_header_octet
    lea     rsi, [rbp + ZE_HDESC]
    mov     rdi, r12
    mov     rcx, [rbp + ZE_HDLEN]
    rep     movsb
    mov     r12, rdi
    mov     r10, r12
    mov     r11, r13
    cmp     qword [rbp + ZE_NSTREAMS], 1
    jne     .ls_streams
    lea     rsi, [rbp + ZE_LIT]
    mov     rdx, r14
    call    .huf_stream
    jc      .ls_full
    mov     r12, r10
    clc
    ret
.ls_streams:
    mov     rax, [rbp + ZE_SIZES]
    mov     [r10], ax
    mov     rax, [rbp + ZE_SIZES + 8]
    mov     [r10 + 2], ax
    mov     rax, [rbp + ZE_SIZES + 16]
    mov     [r10 + 4], ax
    add     r10, 6
    xor     r15d, r15d                      ; the stream
.ls_stream:
    mov     rdx, [rbp + ZE_SEG]
    mov     rsi, rdx
    imul    rsi, r15
    cmp     r15d, 3
    jne     .ls_stream_count
    mov     rdx, r14
    sub     rdx, rsi
.ls_stream_count:
    lea     rax, [rbp + ZE_LIT]
    add     rsi, rax
    call    .huf_stream
    jc      .ls_full
    inc     r15d
    cmp     r15d, 4
    jb      .ls_stream
    mov     r12, r10
    clc
    ret
.ls_rle:
    ; RLE_Literals_Block: the header (as raw's, type 1), the octet
    lea     rax, [r12 + 4]
    cmp     rax, r13
    ja      .ls_full
    mov     eax, 1
    call    .literals_header
    mov     rax, [rbp + ZE_MAXSYM]
    mov     [r12], al
    inc     r12
    clc
    ret
.ls_raw:
    ; Raw_Literals_Block: the header (1 octet below 32, 2 below 4,096, else 3), the octets
    lea     rax, [r12 + r14 + 3]
    cmp     rax, r13
    ja      .ls_full
    xor     eax, eax
    call    .literals_header
    lea     rsi, [rbp + ZE_LIT]
    mov     rdi, r12
    mov     rcx, r14
    rep     movsb
    mov     r12, rdi
    clc
    ret
.ls_full:
    stc
    ret

; .literals_header: eax = the type (0 raw, 1 RLE), r14 = Regenerated_Size -> its header at r12
; (Size_Format 0: 5 bits; 1: 12 bits; 3: 20 bits), r12 past it (room checked). Clobbers rax, rcx.
.literals_header:
    cmp     r14, 32
    jae     .lh_two
    mov     ecx, r14d
    shl     ecx, 3
    or      eax, ecx
    mov     [r12], al
    inc     r12
    ret
.lh_two:
    mov     ecx, r14d
    shl     ecx, 4
    or      eax, ecx
    cmp     r14, 4096
    jae     .lh_three
    or      eax, 1 << 2
    mov     [r12], ax
    add     r12, 2
    ret
.lh_three:
    or      eax, 3 << 2
    mov     [r12], ax
    shr     eax, 16
    mov     [r12 + 2], al
    add     r12, 3
    ret

; .stream_size: rsi = literals, rdx = their count -> rax = their Huffman stream's octets: the
; codes' bits and the end mark, rounded up (exactly what .huf_stream writes). Clobbers rax, rcx,
; rdx.
.stream_size:
    mov     eax, 1
    test    rdx, rdx
    jz      .ssz_done
.ssz_next:
    movzx   ecx, byte [rsi + rdx - 1]
    movzx   ecx, byte [rbp + ZE_HLEN + rcx]
    add     rax, rcx
    dec     rdx
    jnz     .ssz_next
.ssz_done:
    add     rax, 7
    shr     rax, 3
    ret

; .huf_stream: rsi = literals, rdx = their count, r10 = the output (bound r11) -> their Huffman
; stream at r10 (from the last literal to the first: the decoder, reading from the end, meets the
; first first; then the end mark), r10 past it, CF clear; CF set when full. Clobbers rax, rbx,
; rcx, rdx, rdi, r8, r9.
.huf_stream:
    xor     r8d, r8d
    xor     r9d, r9d
    lea     rdi, [rsi + rdx]
.hst_next:
    cmp     rdi, rsi
    jbe     .bw_close
    dec     rdi
    movzx   eax, byte [rdi]
    movzx   edx, word [rbp + ZE_HCODE + rax * 2]
    movzx   ebx, byte [rbp + ZE_HLEN + rax]
    ZE_PUT  rdx, ebx
    cmp     r9d, 48
    jb      .hst_next
    call    .bw_flush
    jnc     .hst_next
    ret

; -----------------------------------------------------------------------------
; .huf_describe: the weights of symbols 0 to ZE_MAXSYM - 1 (ZE_WEIGHTS; the last symbol's is
;   implied) as a Huffman_Tree_Description (4.2.1) in ZE_HDESC -> ZE_HDLEN its octets, CF clear;
;   CF set when no form holds them (past 128 weights with FSE no help). FSE-coded (accuracy 6 at
;   most; 3 weights at least, two values at least, one of them twice: the reference's
;   HUF_compressWeights) or direct (4 bits a weight, 128 at most): the smaller. Clobbers rax, rbx,
;   rcx, rdx, rsi, rdi, r8-r11, r15.
; -----------------------------------------------------------------------------
.huf_describe:
    push    r14
    mov     r14, [rbp + ZE_MAXSYM]          ; the weights described
    mov     qword [rbp + ZE_HDLEN], -1      ; (none yet)
    cmp     r14, 2
    jbe     .hd_direct
    lea     rdi, [rbp + ZE_FCOUNT_WT]
    xor     eax, eax
    mov     ecx, 16
    rep     stosd
    xor     ecx, ecx
.hd_count:
    movzx   eax, byte [rbp + ZE_WEIGHTS + rcx]
    inc     dword [rbp + ZE_FCOUNT_WT + rax * 4]
    inc     ecx
    cmp     rcx, r14
    jb      .hd_count
    xor     ecx, ecx
    xor     edx, edx                        ; the largest count
    xor     ebx, ebx                        ; the highest value used
.hd_values:
    mov     eax, [rbp + ZE_FCOUNT_WT + rcx * 4]
    test    eax, eax
    jz      .hd_values_next
    mov     ebx, ecx
    cmp     eax, edx
    cmova   edx, eax
.hd_values_next:
    inc     ecx
    cmp     ecx, 16
    jb      .hd_values
    cmp     edx, 1
    je      .hd_direct                      ; each value once: nothing to gain
    cmp     rdx, r14
    je      .hd_direct                      ; one value only
    mov     edi, 6
    mov     rsi, r14
    mov     edx, ebx
    call    .optimal_log
    mov     [rbp + ZE_WT_LOG], rax
    lea     rdi, [rbp + ZE_FCOUNT_WT]
    lea     ecx, [rbx + 1]
    mov     edx, eax
    mov     r8, r14
    call    .normalize
    lea     r10, [rbp + ZE_HDESC + 1]
    lea     r11, [rbp + ZE_HDESC + 272]
    lea     esi, [rbx + 1]
    mov     edx, [rbp + ZE_WT_LOG]
    call    .write_ncount
    jc      .hd_direct
    lea     rdi, [rbp + ZE_CT_WT]
    lea     esi, [rbx + 1]
    mov     edx, [rbp + ZE_WT_LOG]
    call    .build_ctable
    call    .fse_weights
    jc      .hd_direct
    lea     rax, [rbp + ZE_HDESC + 1]
    sub     r10, rax
    cmp     r10, 127
    ja      .hd_direct                      ; (the header octet holds 1 to 127)
    mov     [rbp + ZE_HDESC], r10b
    inc     r10
    mov     [rbp + ZE_HDLEN], r10
.hd_direct:
    cmp     r14, 128
    ja      .hd_chosen
    lea     rax, [r14 + 1]
    shr     rax, 1
    inc     rax                             ; the direct form's octets
    cmp     rax, [rbp + ZE_HDLEN]
    jae     .hd_chosen                      ; (none yet is -1: never this)
    mov     [rbp + ZE_HDLEN], rax
    lea     ecx, [r14 + 127]
    mov     [rbp + ZE_HDESC], cl
    xor     ecx, ecx
.hd_pair:
    movzx   edx, byte [rbp + ZE_WEIGHTS + rcx]
    shl     edx, 4
    lea     rsi, [rcx + 1]
    xor     edi, edi
    cmp     rsi, r14
    jae     .hd_pair_low                    ; (an odd count: the last low nibble 0)
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
.hd_pair_low:
    or      edx, edi
    mov     rsi, rcx
    shr     rsi, 1
    mov     [rbp + ZE_HDESC + 1 + rsi], dl
    add     ecx, 2
    cmp     rcx, r14
    jb      .hd_pair
.hd_chosen:
    pop     r14
    cmp     qword [rbp + ZE_HDLEN], -1
    je      .hd_none
    clc
    ret
.hd_none:
    stc
    ret

; .fse_weights: the r14 weights (ZE_WEIGHTS, 3 or more) FSE-coded with ZE_CT_WT (ZE_WT_LOG its
;   log) by two interleaved states, as the reference's FSE_compress_usingCTable writes them: from
;   the last weight to the first, the last two setting the states (ZE_INIT2: odd counts start
;   with state 1 and code one more on it), then two more when the rest is 2 mod 4, then four a
;   step (state 2, state 1, state 2, state 1); the states flushed (state 2, then state 1) and the
;   end mark, at r10 (bound r11) -> r10 past it; CF when full. Clobbers rax, rbx, rcx, rdx, rsi,
;   rdi, r8, r9, r15.
.fse_weights:
    xor     r8d, r8d
    xor     r9d, r9d
    mov     rsi, r14
    test    r14, 1
    jz      .fw_even
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_INIT2 rbx, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_INIT2 r15, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE rbx, ZE_CT_WT, rdi
    call    .bw_flush
    jc      .fw_done
    jmp     .fw_join
.fw_even:
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_INIT2 r15, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_INIT2 rbx, ZE_CT_WT, rdi
.fw_join:
    lea     rax, [r14 - 2]
    test    eax, 2
    jz      .fw_four
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE r15, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE rbx, ZE_CT_WT, rdi
    call    .bw_flush
    jc      .fw_done
.fw_four:
    test    rsi, rsi
    jz      .fw_states
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE r15, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE rbx, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE r15, ZE_CT_WT, rdi
    dec     rsi
    movzx   edi, byte [rbp + ZE_WEIGHTS + rsi]
    ZE_ENCODE rbx, ZE_CT_WT, rdi
    call    .bw_flush
    jc      .fw_done
    jmp     .fw_four
.fw_states:
    mov     edx, [rbp + ZE_WT_LOG]
    ZE_PUT  r15, edx
    call    .bw_flush
    jc      .fw_done
    mov     edx, [rbp + ZE_WT_LOG]
    ZE_PUT  rbx, edx
    jmp     .bw_close
.fw_done:
    ret

; -----------------------------------------------------------------------------
; .sequences_section: the block's ZE_NSEQ sequences as its Sequences_Section at r12 -> r12 past
;   it, CF clear; CF set when the output is full. Number_of_Sequences; with none, nothing more;
;   else the modes, the three tables' descriptions (LL, OF, ML) and the bitstream. Clobbers
;   rax, rbx, rcx, rdx, rsi, rdi, r8-r11, r14, r15 (r13 borrowed and given back).
; -----------------------------------------------------------------------------
.sequences_section:
    mov     rax, [rbp + ZE_NSEQ]
    lea     rcx, [r12 + 2]
    cmp     rcx, r13
    ja      .ss_full
    cmp     eax, 128
    jae     .ss_count_two
    mov     [r12], al
    inc     r12
    jmp     .ss_counted
.ss_count_two:
    mov     ecx, eax                        ; (2,048 at most: below 0x7F00)
    shr     ecx, 8
    add     ecx, 128
    mov     [r12], cl
    mov     [r12 + 1], al
    add     r12, 2
.ss_counted:
    test    eax, eax
    jz      .ss_done
    ; ---- each sequence's codes counted
    lea     rdi, [rbp + ZE_FCOUNT_LL]
    xor     eax, eax
    mov     ecx, 3 * 64
    rep     stosd
    xor     r14d, r14d
.ss_count:
    call    .seq_codes
    mov     rax, [rbp + ZE_C_LL]
    inc     dword [rbp + ZE_FCOUNT_LL + rax * 4]
    mov     rax, [rbp + ZE_C_OF]
    inc     dword [rbp + ZE_FCOUNT_OF + rax * 4]
    mov     rax, [rbp + ZE_C_ML]
    inc     dword [rbp + ZE_FCOUNT_ML + rax * 4]
    inc     r14
    cmp     r14, [rbp + ZE_NSEQ]
    jb      .ss_count
    ; ---- the three tables
    xor     ecx, ecx
    mov     edx, 9
    lea     r10, [rel ze_ll_default]
    mov     r11d, 36 | 6 << 8
    call    .choose_table
    mov     ecx, 1
    mov     edx, 8
    lea     r10, [rel ze_of_default]
    mov     r11d, 29 | 5 << 8
    call    .choose_table
    mov     ecx, 2
    mov     edx, 9
    lea     r10, [rel ze_ml_default]
    mov     r11d, 53 | 6 << 8
    call    .choose_table
    ; ---- Symbol_Compression_Modes, the descriptions
    mov     rax, [rbp + ZE_DLEN_LL]
    add     rax, [rbp + ZE_DLEN_LL + 8]
    add     rax, [rbp + ZE_DLEN_LL + 16]
    lea     rax, [r12 + rax + 1]
    cmp     rax, r13
    ja      .ss_full
    mov     eax, [rbp + ZE_MODE_LL]
    shl     eax, 6
    mov     ecx, [rbp + ZE_MODE_LL + 8]
    shl     ecx, 4
    or      eax, ecx
    mov     ecx, [rbp + ZE_MODE_LL + 16]
    shl     ecx, 2
    or      eax, ecx
    mov     [r12], al
    inc     r12
    mov     rdi, r12
    lea     rsi, [rbp + ZE_DESC_LL]
    mov     rcx, [rbp + ZE_DLEN_LL]
    rep     movsb
    lea     rsi, [rbp + ZE_DESC_OF]
    mov     rcx, [rbp + ZE_DLEN_LL + 8]
    rep     movsb
    lea     rsi, [rbp + ZE_DESC_ML]
    mov     rcx, [rbp + ZE_DLEN_LL + 16]
    rep     movsb
    mov     r12, rdi
    ; ---- the bitstream: the last sequence sets the states (ML, OF, LL) and gives its extra bits;
    ; then each before it, from the last: codes OF, ML, LL, extra bits LL, ML, OF; the states
    ; flushed ML, OF, LL; the end mark (rbx LL's state, r13 ML's, r15 OF's)
    mov     r10, r12
    mov     r11, r13
    xor     r8d, r8d
    xor     r9d, r9d
    mov     r14, [rbp + ZE_NSEQ]
    dec     r14
    call    .seq_codes
    mov     rdi, [rbp + ZE_C_ML]
    ZE_INIT2 r13, ZE_CT_ML, rdi
    mov     rdi, [rbp + ZE_C_OF]
    ZE_INIT2 r15, ZE_CT_OF, rdi
    mov     rdi, [rbp + ZE_C_LL]
    ZE_INIT2 rbx, ZE_CT_LL, rdi
    call    .seq_extras
    call    .bw_flush
    jc      .ss_full_back
.ss_encode:
    test    r14, r14
    jz      .ss_states
    dec     r14
    call    .seq_codes
    mov     rdi, [rbp + ZE_C_OF]
    ZE_ENCODE r15, ZE_CT_OF, rdi
    mov     rdi, [rbp + ZE_C_ML]
    ZE_ENCODE r13, ZE_CT_ML, rdi
    mov     rdi, [rbp + ZE_C_LL]
    ZE_ENCODE rbx, ZE_CT_LL, rdi
    call    .bw_flush
    jc      .ss_full_back
    call    .seq_extras
    call    .bw_flush
    jc      .ss_full_back
    jmp     .ss_encode
.ss_states:
    mov     edx, [rbp + ZE_LOG_LL + 16]
    ZE_PUT  r13, edx
    call    .bw_flush
    jc      .ss_full_back
    mov     edx, [rbp + ZE_LOG_LL + 8]
    ZE_PUT  r15, edx
    call    .bw_flush
    jc      .ss_full_back
    mov     edx, [rbp + ZE_LOG_LL]
    ZE_PUT  rbx, edx
    call    .bw_close
    jc      .ss_full_back
    mov     r13, r11
    mov     r12, r10
.ss_done:
    clc
    ret
.ss_full_back:
    mov     r13, r11
.ss_full:
    stc
    ret

; .seq_codes: r14 = a sequence's index -> ZE_C_LL, ZE_C_ML, ZE_C_OF its three codes (literal
; length: the table below 64, else highbit + 19; match length - 3: the table below 128, else
; highbit + 36; Offset_Value: its highbit). Clobbers rax, rcx.
.seq_codes:
    movzx   eax, word [rbp + ZE_SEQ + r14 * 8]
    cmp     eax, 64
    jae     .sc_ll_long
    lea     rcx, [rel ze_ll_code]
    movzx   eax, byte [rcx + rax]
    jmp     .sc_ll
.sc_ll_long:
    bsr     eax, eax
    add     eax, 19
.sc_ll:
    mov     [rbp + ZE_C_LL], rax
    movzx   eax, word [rbp + ZE_SEQ + r14 * 8 + 2]
    cmp     eax, 128
    jae     .sc_ml_long
    lea     rcx, [rel ze_ml_code]
    movzx   eax, byte [rcx + rax]
    jmp     .sc_ml
.sc_ml_long:
    bsr     eax, eax
    add     eax, 36
.sc_ml:
    mov     [rbp + ZE_C_ML], rax
    mov     eax, [rbp + ZE_SEQ + r14 * 8 + 4]
    bsr     eax, eax
    mov     [rbp + ZE_C_OF], rax
    ret

; .seq_extras: the extra bits of sequence r14 (its codes in ZE_C_*): the literal length's, the
; match length's (of the length less 3), the offset's (Offset_Value's low code bits); 45 bits at
; most. Clobbers rax, rcx, rdx, rsi, rdi.
.seq_extras:
    movzx   esi, word [rbp + ZE_SEQ + r14 * 8]
    mov     rdi, [rbp + ZE_C_LL]
    lea     rax, [rel ze_ll_bits]
    movzx   edx, byte [rax + rdi]
    ZE_PUT  rsi, edx
    movzx   esi, word [rbp + ZE_SEQ + r14 * 8 + 2]
    mov     rdi, [rbp + ZE_C_ML]
    lea     rax, [rel ze_ml_bits]
    movzx   edx, byte [rax + rdi]
    ZE_PUT  rsi, edx
    mov     esi, [rbp + ZE_SEQ + r14 * 8 + 4]
    mov     rdx, [rbp + ZE_C_OF]
    ZE_PUT  rsi, edx
    ret

; -----------------------------------------------------------------------------
; .choose_table: ecx = the kind (0 literal lengths, 1 offsets, 2 match lengths: its counts at
;   ZE_FCOUNT_LL + 256 kind), edx = its largest log, r10 = its predefined distribution, r11 =
;   that one's symbols | its log << 8 -> the kind's mode (0 predefined, 1 RLE, 2 FSE), its table's
;   log, its description (ZE_DESC_LL + 128 kind; ZE_DLEN_LL + 8 kind octets) and its CTable
;   (ZE_CT_LL + ZE_CT_SIZE kind). The cheapest by the estimate (1/256 bits): RLE when one code is
;   used (8 bits, none a symbol); predefined when every code used has a share there; FSE with
;   two codes or more (the description's bits plus the counts' cost). Clobbers rax, rbx, rcx,
;   rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
.choose_table:
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12d, ecx                       ; the kind
    mov     r15d, edx                       ; the largest log
    mov     [rbp + ZE_DEF_NORM], r10
    mov     [rbp + ZE_DEF_INFO], r11
    mov     r13d, ecx
    shl     r13d, 8
    lea     r13, [rbp + ZE_FCOUNT_LL + r13]   ; the counts
    xor     ecx, ecx
    xor     ebx, ebx                        ; the codes used
    xor     r14d, r14d                      ; the highest
.ct_used:
    cmp     dword [r13 + rcx * 4], 0
    je      .ct_used_next
    inc     ebx
    mov     r14d, ecx
.ct_used_next:
    inc     ecx
    cmp     ecx, 64
    jb      .ct_used
    mov     qword [rbp + ZE_BEST], -1
    mov     qword [rbp + ZE_MODE_LL + r12 * 8], 0
    cmp     ebx, 1
    jne     .ct_predefined
    mov     qword [rbp + ZE_BEST], 8 * 256  ; RLE: its one octet
    mov     qword [rbp + ZE_MODE_LL + r12 * 8], 1
.ct_predefined:
    mov     rax, [rbp + ZE_DEF_INFO]
    movzx   ecx, al                         ; the predefined distribution's symbols
    cmp     r14d, ecx
    jae     .ct_fse                         ; a code past it (an offset code past 28)
    mov     rdi, r13
    mov     rsi, [rbp + ZE_DEF_NORM]
    movzx   edx, ah
    call    .cost
    cmp     rax, [rbp + ZE_BEST]
    jae     .ct_fse
    mov     [rbp + ZE_BEST], rax
    mov     qword [rbp + ZE_MODE_LL + r12 * 8], 0
.ct_fse:
    cmp     ebx, 2
    jb      .ct_build
    mov     edi, r15d
    mov     rsi, [rbp + ZE_NSEQ]
    mov     edx, r14d
    call    .optimal_log
    mov     [rbp + ZE_FSE_LOG], rax
    mov     rdi, r13
    lea     ecx, [r14 + 1]
    mov     edx, eax
    mov     r8, [rbp + ZE_NSEQ]
    call    .normalize
    lea     r10, [rbp + ZE_NCOUNT]
    lea     r11, [rbp + ZE_NCOUNT + 128]
    lea     esi, [r14 + 1]
    mov     edx, [rbp + ZE_FSE_LOG]
    call    .write_ncount
    jc      .ct_build
    lea     rax, [rbp + ZE_NCOUNT]
    sub     r10, rax
    mov     [rbp + ZE_FSE_DLEN], r10
    mov     rdi, r13
    lea     rsi, [rbp + ZE_NORM]
    lea     ecx, [r14 + 1]
    mov     edx, [rbp + ZE_FSE_LOG]
    call    .cost
    mov     rcx, [rbp + ZE_FSE_DLEN]
    shl     rcx, 11                         ; its octets' bits, in 1/256 bits
    add     rax, rcx
    cmp     rax, [rbp + ZE_BEST]
    jae     .ct_build
    mov     [rbp + ZE_BEST], rax
    mov     qword [rbp + ZE_MODE_LL + r12 * 8], 2
.ct_build:
    mov     edi, r12d
    imul    edi, edi, ZE_CT_SIZE
    lea     rdi, [rbp + ZE_CT_LL + rdi]     ; the CTable
    mov     eax, r12d
    shl     eax, 7
    lea     r8, [rbp + ZE_DESC_LL + rax]    ; the description
    mov     rax, [rbp + ZE_MODE_LL + r12 * 8]
    cmp     eax, 1
    je      .ct_rle
    ja      .ct_compressed
    ; predefined: its distribution into ZE_NORM, its table; no description
    mov     rsi, [rbp + ZE_DEF_NORM]
    mov     rax, [rbp + ZE_DEF_INFO]
    movzx   ecx, al
    xor     edx, edx
.ct_copy:
    movzx   eax, word [rsi + rdx * 2]
    mov     [rbp + ZE_NORM + rdx * 2], ax
    inc     edx
    cmp     edx, ecx
    jb      .ct_copy
    mov     esi, ecx
    mov     rax, [rbp + ZE_DEF_INFO]
    movzx   edx, ah
    mov     [rbp + ZE_LOG_LL + r12 * 8], rdx
    call    .build_ctable
    mov     qword [rbp + ZE_DLEN_LL + r12 * 8], 0
    jmp     .ct_done
.ct_rle:
    ; RLE: one cell (state 0 stays 0, no bits); its code the description
    mov     word [rdi], 0
    mov     qword [rdi + ZE_CT_TT + r14 * 8], 0
    mov     qword [rbp + ZE_LOG_LL + r12 * 8], 0
    mov     [r8], r14b
    mov     qword [rbp + ZE_DLEN_LL + r12 * 8], 1
    jmp     .ct_done
.ct_compressed:
    ; FSE: ZE_NORM holds its distribution still; its description sized in ZE_NCOUNT
    lea     esi, [r14 + 1]
    mov     edx, [rbp + ZE_FSE_LOG]
    mov     [rbp + ZE_LOG_LL + r12 * 8], rdx
    call    .build_ctable
    mov     rcx, [rbp + ZE_FSE_DLEN]
    mov     [rbp + ZE_DLEN_LL + r12 * 8], rcx
    lea     rsi, [rbp + ZE_NCOUNT]
    mov     rdi, r8
    rep     movsb
.ct_done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .cost: rdi = u32 counts, rsi = a distribution (i16; -1 counted as 1), ecx = its symbols, edx =
; its log -> rax = the counts' cost under it in 1/256 bits (each count times 256 log - 256
; log2 share); -1 when a counted symbol has no share. Clobbers rax, rcx, rdx, r8-r11.
.cost:
    mov     r8d, edx
    shl     r8d, 8
    xor     r9d, r9d
    xor     r10d, r10d
.cost_symbol:
    cmp     r10d, ecx
    jae     .cost_done
    mov     r11d, [rdi + r10 * 4]
    test    r11d, r11d
    jz      .cost_next
    movsx   eax, word [rsi + r10 * 2]
    test    eax, eax
    jz      .cost_none
    jns     .cost_share
    mov     eax, 1
.cost_share:
    lea     rdx, [rel ze_log2]
    movzx   eax, word [rdx + rax * 2]
    mov     edx, r8d
    sub     edx, eax
    imul    rdx, r11
    add     r9, rdx
.cost_next:
    inc     r10d
    jmp     .cost_symbol
.cost_done:
    mov     rax, r9
    ret
.cost_none:
    mov     rax, -1
    ret

; .optimal_log: edi = the largest log, rsi = the symbols coded (2 or more), edx = the highest
; symbol value (1 or more) -> eax = the table's log (the reference's FSE_optimalTableLog, signed
; where it wraps): min(largest, highbit(n - 1) - 2), raised to min(highbit(n) + 1, highbit(highest)
; + 2) so every symbol has room, within 5 and the largest. Clobbers rax, rcx, rdx.
.optimal_log:
    lea     rax, [rsi - 1]
    bsr     rax, rax
    sub     eax, 2
    cmp     eax, edi
    cmovg   eax, edi
    bsr     rcx, rsi
    inc     ecx
    bsr     edx, edx
    add     edx, 2
    cmp     ecx, edx
    cmova   ecx, edx
    cmp     eax, ecx
    cmovl   eax, ecx
    mov     ecx, 5
    cmp     eax, ecx
    cmovl   eax, ecx
    cmp     eax, edi
    cmovg   eax, edi
    ret

; .normalize: rdi = u32 counts, ecx = the symbols (the highest used + 1), edx = the log, r8 = the
; counts' total -> ZE_NORM a distribution summing to 2^log exactly: each used symbol its share
; rounded to the nearest (1 at least), a surplus taken one at a time from the largest share (a
; unit costs it the least), a shortfall given to the largest. 2^log is above the symbols used
; (.optimal_log's floor), so the surplus always finds a share above 1. Clobbers rax, rcx, rdx,
; rsi, r9-r11.
.normalize:
    push    rbx
    push    r12
    mov     r9d, ecx
    mov     ecx, edx
    mov     r11d, 1
    shl     r11d, cl                        ; 2^log (cl stays the log in the loop)
    xor     r12d, r12d                      ; the sum
    xor     esi, esi
.nz_share:
    mov     eax, [rdi + rsi * 4]
    test    eax, eax
    jz      .nz_store
    shl     rax, cl
    mov     rdx, r8
    shr     rdx, 1
    add     rax, rdx
    xor     edx, edx
    div     r8
    test    eax, eax
    jnz     .nz_store
    mov     eax, 1
.nz_store:
    mov     [rbp + ZE_NORM + rsi * 2], ax
    add     r12d, eax
    inc     esi
    cmp     esi, r9d
    jb      .nz_share
.nz_over:
    cmp     r12d, r11d
    jbe     .nz_under
    call    .nz_largest
    dec     word [rbp + ZE_NORM + rbx * 2]
    dec     r12d
    jmp     .nz_over
.nz_under:
    jae     .nz_done
    call    .nz_largest
    mov     eax, r11d
    sub     eax, r12d
    add     [rbp + ZE_NORM + rbx * 2], ax
.nz_done:
    pop     r12
    pop     rbx
    ret
; .nz_largest: -> ebx = the symbol of the largest share (the first of equals). Clobbers rax, rdx,
; rsi.
.nz_largest:
    xor     esi, esi
    xor     ebx, ebx
    xor     eax, eax
.nzl_next:
    movzx   edx, word [rbp + ZE_NORM + rsi * 2]
    cmp     edx, eax
    jbe     .nzl_skip
    mov     eax, edx
    mov     ebx, esi
.nzl_skip:
    inc     esi
    cmp     esi, r9d
    jb      .nzl_next
    ret

; -----------------------------------------------------------------------------
; .write_ncount: esi = the symbols (the highest used + 1), edx = the log, ZE_NORM their
;   distribution -> its FSE table description (4.1.1; the reference's FSE_writeNCount): the log
;   less 5 in 4 bits, then each count + 1 in nbBits bits (one fewer below max = 2 threshold - 1 -
;   remaining; at threshold or above, offset by max), zero runs after a zero count as 2-bit
;   flags (3: three more and another flag), the threshold shrinking with the remaining; at r10
;   (bound r11) -> r10 past it, CF clear; CF set when full. Clobbers rax, rcx, rdx, rsi, rdi, r8,
;   r9.
; -----------------------------------------------------------------------------
.write_ncount:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    xor     r8d, r8d
    xor     r9d, r9d
    mov     r12d, esi                       ; the alphabet
    lea     edi, [rdx - 5]
    ZE_PUT  rdi, 4
    mov     ecx, edx
    mov     r13d, 1
    shl     r13d, cl                        ; threshold
    lea     r14d, [r13 + 1]                 ; remaining (+1: the convention)
    lea     r15d, [rdx + 1]                 ; nbBits
    xor     ebx, ebx                        ; the symbol
    xor     esi, esi                        ; the last count was 0
.wn_symbol:
    cmp     ebx, r12d
    jae     .wn_end
    cmp     r14d, 1
    jle     .wn_end
    test    esi, esi
    jz      .wn_count
    mov     edi, ebx                        ; the run's start
.wn_zero:
    cmp     word [rbp + ZE_NORM + rbx * 2], 0
    jne     .wn_three
    inc     ebx
    cmp     ebx, r12d
    jb      .wn_zero
    jmp     .wn_end                         ; (cannot be: the last symbol counts)
.wn_three:
    lea     eax, [rdi + 3]
    cmp     ebx, eax
    jb      .wn_rest
    add     edi, 3
    mov     edx, 3
    ZE_PUT  rdx, 2
    cmp     r9d, 32
    jb      .wn_three
    call    .bw_flush
    jc      .wn_full
    jmp     .wn_three
.wn_rest:
    mov     edx, ebx
    sub     edx, edi
    ZE_PUT  rdx, 2
.wn_count:
    movsx   eax, word [rbp + ZE_NORM + rbx * 2]
    inc     ebx
    lea     edx, [r13 * 2 - 1]
    sub     edx, r14d                       ; max
    mov     ecx, eax
    test    ecx, ecx
    jns     .wn_spend
    neg     ecx
.wn_spend:
    sub     r14d, ecx
    inc     eax
    cmp     eax, r13d
    jl      .wn_value
    add     eax, edx
.wn_value:
    xor     esi, esi
    cmp     eax, 1
    sete    sil
    mov     ecx, r15d
    cmp     eax, edx
    jge     .wn_bits
    dec     ecx
.wn_bits:
    mov     edi, eax
    mov     edx, ecx
    ZE_PUT  rdi, edx
.wn_shrink:
    cmp     r14d, r13d
    jge     .wn_flush
    dec     r15d
    shr     r13d, 1
    jmp     .wn_shrink
.wn_flush:
    cmp     r9d, 32
    jb      .wn_symbol
    call    .bw_flush
    jc      .wn_full
    jmp     .wn_symbol
.wn_end:
    call    .bw_flush
    jc      .wn_full
    test    r9d, r9d
    jz      .wn_done
    cmp     r10, r11
    jae     .wn_full
    mov     [r10], r8b
    inc     r10
.wn_done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    clc
    ret
.wn_full:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    stc
    ret

; -----------------------------------------------------------------------------
; .build_ctable: rdi = a CTable, esi = the symbols, edx = the log, ZE_NORM their distribution
;   (-1 allowed: the predefined ones) -> the table (the reference's FSE_buildCTable): the symbols
;   spread as the decoder spreads them; the states (size + cell) in symbol order, each symbol's
;   run from its cumulative count; each symbol's transform: for a count c of 2 or more,
;   maxBitsOut = log - highbit(c - 1), deltaNbBits = (maxBitsOut << 16) - (c << maxBitsOut),
;   deltaFindState = cumulative - c; for 1 and -1, (log << 16) - size and cumulative - 1. Keeps
;   r10 and r11 (the bit writer's cursor and bound: the weights' bitstream follows their
;   description). Clobbers rax, rcx, rdx, r9.
; -----------------------------------------------------------------------------
.build_ctable:
    push    rbx
    push    r10
    push    r11
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r9d, esi
    mov     r10d, edx
    mov     ecx, edx
    mov     r11d, 1
    shl     r11d, cl                        ; the size
    lea     r12d, [r11 - 1]                 ; the highest cell the spread may use
    mov     word [rbp + ZE_CUMUL], 0
    xor     ecx, ecx
    xor     edx, edx
.bc_cumul:
    movsx   eax, word [rbp + ZE_NORM + rcx * 2]
    cmp     eax, -1
    jne     .bc_cumul_add
    mov     [rbp + ZE_SPREAD + r12], cl     ; "less than 1": a top cell
    dec     r12d
    mov     eax, 1
.bc_cumul_add:
    add     edx, eax
    mov     [rbp + ZE_CUMUL + rcx * 2 + 2], dx
    inc     ecx
    cmp     ecx, r9d
    jb      .bc_cumul
    mov     r13d, r11d
    shr     r13d, 1
    mov     eax, r11d
    shr     eax, 3
    lea     r13d, [r13 + rax + 3]           ; the step
    lea     r14d, [r11 - 1]                 ; the mask
    xor     edx, edx                        ; the position
    xor     ecx, ecx
.bc_symbol:
    movsx   ebx, word [rbp + ZE_NORM + rcx * 2]
.bc_place:
    test    ebx, ebx
    jle     .bc_symbol_next
    mov     [rbp + ZE_SPREAD + rdx], cl
.bc_step:
    add     edx, r13d
    and     edx, r14d
    cmp     edx, r12d
    ja      .bc_step
    dec     ebx
    jmp     .bc_place
.bc_symbol_next:
    inc     ecx
    cmp     ecx, r9d
    jb      .bc_symbol
    xor     ecx, ecx
.bc_state:
    movzx   eax, byte [rbp + ZE_SPREAD + rcx]
    movzx   edx, word [rbp + ZE_CUMUL + rax * 2]
    inc     word [rbp + ZE_CUMUL + rax * 2]
    lea     ebx, [r11 + rcx]
    mov     [rdi + rdx * 2], bx
    inc     ecx
    cmp     ecx, r11d
    jb      .bc_state
    xor     r13d, r13d                      ; the symbol
    xor     r15d, r15d                      ; the cumulative count
.bc_transform:
    movsx   eax, word [rbp + ZE_NORM + r13 * 2]
    test    eax, eax
    jz      .bc_unused
    cmp     eax, 1
    jle     .bc_one
    lea     ecx, [rax - 1]
    bsr     ecx, ecx
    neg     ecx
    add     ecx, r10d                       ; maxBitsOut
    mov     ebx, eax
    shl     ebx, cl                         ; minStatePlus
    mov     edx, ecx
    shl     edx, 16
    sub     edx, ebx
    mov     [rdi + ZE_CT_TT + r13 * 8 + 4], edx
    mov     edx, r15d
    sub     edx, eax
    mov     [rdi + ZE_CT_TT + r13 * 8], edx
    add     r15d, eax
    jmp     .bc_transform_next
.bc_one:
    mov     edx, r10d
    shl     edx, 16
    sub     edx, r11d
    mov     [rdi + ZE_CT_TT + r13 * 8 + 4], edx
    lea     edx, [r15 - 1]
    mov     [rdi + ZE_CT_TT + r13 * 8], edx
    inc     r15d
    jmp     .bc_transform_next
.bc_unused:
    lea     edx, [r10 + 1]
    shl     edx, 16
    sub     edx, r11d
    mov     [rdi + ZE_CT_TT + r13 * 8 + 4], edx
    mov     dword [rdi + ZE_CT_TT + r13 * 8], 0
.bc_transform_next:
    inc     r13d
    cmp     r13d, r9d
    jb      .bc_transform
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     r11
    pop     r10
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; .bw_flush: the bit writer's whole octets out at r10 (8 stored at once while 8 fit before r11,
;   else one by one) -> CF set when they pass r11. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
.bw_flush:
    mov     ecx, r9d
    shr     ecx, 3
    lea     rax, [r10 + 8]
    cmp     rax, r11
    ja      .bw_slow
    mov     [r10], r8
    add     r10, rcx
    shl     ecx, 3
    shr     r8, cl
    and     r9d, 7
    clc
    ret
.bw_slow:
    test    ecx, ecx
    jz      .bw_flushed
    cmp     r10, r11
    jae     .bw_full
    mov     [r10], r8b
    inc     r10
    shr     r8, 8
    sub     r9d, 8
    dec     ecx
    jmp     .bw_slow
.bw_flushed:
    clc
    ret
.bw_full:
    stc
    ret

; .bw_close: the end mark (one 1 bit), the whole octets, then the last partial one -> CF when
; full. Clobbers rax, rcx, rdx.
.bw_close:
    mov     edx, 1
    ZE_PUT  rdx, 1
    call    .bw_flush
    jc      .bw_full
    test    r9d, r9d
    jz      .bw_flushed
    cmp     r10, r11
    jae     .bw_full
    mov     [r10], r8b
    inc     r10
    xor     r8d, r8d
    xor     r9d, r9d
    clc
    ret

; -----------------------------------------------------------------------------
; .huffman: rdi = u32 counts, esi = the symbols, edx = the longest code allowed, rcx = where the
;   lengths go -> a length-limited minimum-redundancy code (compress/deflate.asm's: Moffat and
;   Katajainen's lengths, then the lengths past the limit folded onto it and Kraft's sum brought
;   back to 1 by splitting the deepest shorter code: complete), a single symbol length 1, none
;   all zeros. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
.huffman:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, rdi
    mov     r13d, esi
    mov     r14d, edx
    mov     r15, rcx
    mov     rdi, rcx
    xor     eax, eax
    mov     ecx, esi
    rep     stosb
    xor     ecx, ecx
    xor     ebx, ebx
.hf_gather:
    mov     eax, [r12 + rcx * 4]
    test    eax, eax
    jz      .hf_gather_next
    mov     [rbp + ZE_SORT + rbx * 8], eax
    mov     [rbp + ZE_SORT + rbx * 8 + 4], ecx
    inc     ebx
.hf_gather_next:
    inc     ecx
    cmp     ecx, r13d
    jb      .hf_gather
    cmp     ebx, 1
    ja      .hf_sort
    test    ebx, ebx
    jz      .hf_done
    mov     eax, [rbp + ZE_SORT + 4]
    mov     byte [r15 + rax], 1
    jmp     .hf_done
.hf_sort:
    ; insertion sort by count, then symbol
    mov     ecx, 1
.hf_sort_outer:
    cmp     ecx, ebx
    jae     .hf_sorted
    mov     rax, [rbp + ZE_SORT + rcx * 8]
    mov     edx, ecx
.hf_sort_inner:
    test    edx, edx
    jz      .hf_sort_place
    mov     r8, [rbp + ZE_SORT + rdx * 8 - 8]
    cmp     r8d, eax
    jb      .hf_sort_place
    ja      .hf_sort_shift
    mov     r9, r8
    shr     r9, 32
    mov     r10, rax
    shr     r10, 32
    cmp     r9d, r10d
    jbe     .hf_sort_place
.hf_sort_shift:
    mov     [rbp + ZE_SORT + rdx * 8], r8
    dec     edx
    jmp     .hf_sort_inner
.hf_sort_place:
    mov     [rbp + ZE_SORT + rdx * 8], rax
    inc     ecx
    jmp     .hf_sort_outer
.hf_sorted:
    lea     rdi, [rbp + ZE_SORT]
    mov     esi, ebx
    call    .minimum_redundancy
    lea     rdi, [rbp + ZE_COUNTS]
    xor     eax, eax
    mov     ecx, 36
    rep     stosd
    xor     ecx, ecx
.hf_count_lengths:
    cmp     ecx, ebx
    jae     .hf_limit
    mov     eax, [rbp + ZE_SORT + rcx * 8]
    mov     edx, 32
    cmp     eax, edx
    cmova   eax, edx
    inc     dword [rbp + ZE_COUNTS + rax * 4]
    inc     ecx
    jmp     .hf_count_lengths
.hf_limit:
    mov     ecx, r14d
    inc     ecx
.hf_fold:
    cmp     ecx, 32
    ja      .hf_folded
    mov     eax, [rbp + ZE_COUNTS + rcx * 4]
    add     [rbp + ZE_COUNTS + r14 * 4], eax
    mov     dword [rbp + ZE_COUNTS + rcx * 4], 0
    inc     ecx
    jmp     .hf_fold
.hf_folded:
    xor     r8d, r8d
    mov     ecx, r14d
.hf_kraft:
    mov     eax, [rbp + ZE_COUNTS + rcx * 4]
    mov     edx, r14d
    sub     edx, ecx
    xchg    ecx, edx
    shl     rax, cl
    xchg    ecx, edx
    add     r8, rax
    dec     ecx
    jnz     .hf_kraft
    mov     ecx, r14d
    mov     r9d, 1
    shl     r9, cl
.hf_over:
    cmp     r8, r9
    jbe     .hf_assign
    dec     dword [rbp + ZE_COUNTS + r14 * 4]
    lea     ecx, [r14 - 1]
.hf_over_split:
    cmp     dword [rbp + ZE_COUNTS + rcx * 4], 0
    jne     .hf_over_found
    dec     ecx
    jnz     .hf_over_split
    jmp     .hf_over_next
.hf_over_found:
    dec     dword [rbp + ZE_COUNTS + rcx * 4]
    add     dword [rbp + ZE_COUNTS + rcx * 4 + 4], 2
.hf_over_next:
    dec     r8
    jmp     .hf_over
.hf_assign:
    ; the longest lengths to the rarest symbols (the sort's order)
    xor     ecx, ecx
    mov     edx, r14d
.hf_assign_length:
    test    edx, edx
    jz      .hf_done
    mov     eax, [rbp + ZE_COUNTS + rdx * 4]
.hf_assign_one:
    test    eax, eax
    jz      .hf_assign_shorter
    mov     esi, [rbp + ZE_SORT + rcx * 8 + 4]
    mov     [r15 + rsi], dl
    inc     ecx
    dec     eax
    jmp     .hf_assign_one
.hf_assign_shorter:
    dec     edx
    jmp     .hf_assign_length
.hf_done:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; .minimum_redundancy: rdi = n (count, symbol) pairs sorted ascending by count, esi = n (2 at
; least) -> each pair's low dword its code's length (Moffat and Katajainen, 1995, in place; as in
; compress/deflate.asm). Clobbers rax, rcx, rdx, r8-r10.
.minimum_redundancy:
    mov     eax, [rdi + 8]
    add     [rdi], eax
    xor     r8d, r8d
    mov     r9d, 2
    mov     r10d, 1
.mr_next:
    lea     eax, [rsi - 1]
    cmp     r10d, eax
    jae     .mr_depths
    cmp     r9d, esi
    jae     .mr_root1
    mov     eax, [rdi + r8 * 8]
    cmp     eax, [rdi + r9 * 8]
    jae     .mr_leaf1
.mr_root1:
    mov     eax, [rdi + r8 * 8]
    mov     [rdi + r10 * 8], eax
    mov     [rdi + r8 * 8], r10d
    inc     r8d
    jmp     .mr_second
.mr_leaf1:
    mov     eax, [rdi + r9 * 8]
    mov     [rdi + r10 * 8], eax
    inc     r9d
.mr_second:
    cmp     r9d, esi
    jae     .mr_root2
    cmp     r8d, r10d
    jae     .mr_leaf2
    mov     eax, [rdi + r8 * 8]
    cmp     eax, [rdi + r9 * 8]
    jae     .mr_leaf2
.mr_root2:
    mov     eax, [rdi + r8 * 8]
    add     [rdi + r10 * 8], eax
    mov     [rdi + r8 * 8], r10d
    inc     r8d
    inc     r10d
    jmp     .mr_next
.mr_leaf2:
    mov     eax, [rdi + r9 * 8]
    add     [rdi + r10 * 8], eax
    inc     r9d
    inc     r10d
    jmp     .mr_next
.mr_depths:
    lea     ecx, [rsi - 2]
    mov     dword [rdi + rcx * 8], 0
    dec     ecx
.mr_depth:
    test    ecx, ecx
    js      .mr_leaves
    mov     eax, [rdi + rcx * 8]
    mov     eax, [rdi + rax * 8]
    inc     eax
    mov     [rdi + rcx * 8], eax
    dec     ecx
    jmp     .mr_depth
.mr_leaves:
    mov     r8d, 1
    xor     r9d, r9d
    xor     r10d, r10d
    lea     ecx, [rsi - 2]
    lea     edx, [rsi - 1]
.mr_level:
    test    r8d, r8d
    jz      .mr_done
.mr_used:
    test    ecx, ecx
    js      .mr_assign
    cmp     [rdi + rcx * 8], r10d
    jne     .mr_assign
    inc     r9d
    dec     ecx
    jmp     .mr_used
.mr_assign:
    cmp     r8d, r9d
    jbe     .mr_deeper
    mov     [rdi + rdx * 8], r10d
    dec     edx
    dec     r8d
    jmp     .mr_assign
.mr_deeper:
    lea     r8d, [r9 * 2]
    inc     r10d
    xor     r9d, r9d
    jmp     .mr_level
.mr_done:
    ret
.end:

; -----------------------------------------------------------------------------
; int64_t httpasm_zstd_compress(uint8_t *out, size_t capacity, const uint8_t *in, size_t length)
;   One Zstandard frame (RFC 8878) of in[0..length) into out[0..capacity)
;   (compress/zstd_encode.asm's header has its form). Returns its octets, or -2 when capacity
;   cannot hold it (out's octets then unspecified); httpasm_zstd_compress_bound's octets always
;   suffice. Deterministic. About 85 KiB of stack. in may be NULL with a length of 0. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_zstd_compress:function (httpasm_zstd_compress.end - httpasm_zstd_compress)
align 16
httpasm_zstd_compress:
    jmp     ha_zstd_compress
.end:

; -----------------------------------------------------------------------------
; size_t httpasm_zstd_compress_bound(size_t length)
;   The most octets httpasm_zstd_compress writes for length octets of input: the frame header's
;   14 at most (the magic, the descriptor, a window past a single segment, an 8-octet content
;   size), the octets, and a block header's 3 per block - each block sent no larger than its raw
;   form (an RLE block's 4 octets cover one octet at least; a compressed one goes raw when it is
;   not smaller), and every block but the last covering ZE_SEQ_MAX x 3 = 6,144 octets of input
;   at least: it ends at 16 KiB or when its 2,048 sequences, each a match of 3 octets or more,
;   run out (one block at least: an empty input's). A capacity of this many never answers -2.
;   SIZE_MAX when the sum would pass it. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global httpasm_zstd_compress_bound:function (httpasm_zstd_compress_bound.end - httpasm_zstd_compress_bound)
align 16
httpasm_zstd_compress_bound:
    mov     rax, rdi
    xor     edx, edx
    mov     ecx, ZE_SEQ_MAX * 3
    div     rcx                             ; rax = the whole blocks of the least input, rdx = the rest
    cmp     rdx, 1
    sbb     rax, -1                         ; + 1 for a partial one (CF set: none)
    cmp     rax, 1
    adc     rax, 0                          ; one at least
    lea     rax, [rax + rax * 2 + 14]       ; their headers and the frame's (no overflow: 2^54)
    add     rax, rdi
    jnc     .done
    mov     rax, -1                         ; past SIZE_MAX: saturated
.done:
    ret
.end:
