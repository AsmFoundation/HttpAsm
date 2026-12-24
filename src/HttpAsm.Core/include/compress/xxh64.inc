; =============================================================================
; compress/xxh64.inc - the state of an XXH64 over octets that come one piece after another (compress/xxh64.asm:
; ha_xxh64_begin, _update, _end). M5's client, C5: a Zstandard frame's checksum, block by block.
; =============================================================================
%ifndef HTTPASM_XXH64_INC
%define HTTPASM_XXH64_INC

struc ha_xxh64_state
    .lanes:         resq 4
    .total:         resq 1      ; the octets so far
    .held:          resd 1      ; those of them that do not fill a stripe yet,
    .pad:           resd 1
    .octets:        resb 32     ;  and what they are
endstruc

%endif
