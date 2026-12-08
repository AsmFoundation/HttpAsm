; =============================================================================
; h3/h3.inc - (M4 step 7b) HTTP/3's stream reader, its own layout: opaque to callers, who give
; HTTPASM_H3_READER_SIZE octets of their memory (httpasm_abi.inc has the event it reports and the
; constants callers see). h3/h3_frame.asm says what each state means and when it changes.
; =============================================================================
%ifndef H3_INC
%define H3_INC

; The reader (HTTPASM_H3_READER_SIZE octets: h3_frame.asm stops the build when this differs).
struc h3rd
    .left       resq 1      ; the current frame's payload octets not yet taken from the input (a held octet is
                            ; taken); H3S_BROKEN: the connection error reported, positive
    .type       resq 1      ; the current frame's type; H3S_RAW: the stream's type (a QPACK stream's)
    .kind       resd 1      ; H3K_* | HTTPASM_H3_READ_FROM_SERVER
    .state      resd 1      ; H3S_*
    .flags      resd 1      ; H3F_*
    .held       resd 1      ; octets in .hold (0 to 15: a whole run is parsed as its last octet comes)
    .hold       resb 16     ; one or two varints cut across calls: a frame header, a setting's pair, one value
endstruc

; .kind's low byte: whose frames the stream carries (the placement table's row, with READ_FROM_SERVER). A
; unidirectional stream's is written when its type is read (H3K_CONTROL, H3K_PUSH; a QPACK or unknown stream reads no
; frame and keeps 0): until then it is 0 and read by nothing - H3S_STREAM_TYPE and H3S_STREAM_PUSH never consult it, and
; httpasm_h3_reader_end judges those states before it does (mutation testing found a store of its own here dead).
H3K_REQUEST     equ 0       ; a request stream
H3K_CONTROL     equ 1       ; the peer's control stream (after its type)
H3K_PUSH        equ 2       ; a push stream (after its type and push ID: a server's, to this client)

; .state: what the next octets are.
H3S_HEAD        equ 0       ; a frame header (Type, Length: two varints)
H3S_PASS        equ 1       ; DATA's or HEADERS' payload, or PUSH_PROMISE's field section: handed over in place
H3S_SKIP        equ 2       ; an unknown frame's payload: skipped (RFC 9114 9)
H3S_PAIRS       equ 3       ; SETTINGS' payload: identifier and value pairs
H3S_VALUE       equ 4       ; CANCEL_PUSH's, GOAWAY's or MAX_PUSH_ID's one varint, the whole payload
H3S_PUSH_ID     equ 5       ; PUSH_PROMISE's push ID, before its field section
H3S_STREAM_TYPE equ 6       ; a unidirectional stream's type (its first varint)
H3S_STREAM_PUSH equ 7       ; a push stream's push ID, after its type
H3S_RAW         equ 8       ; a QPACK encoder or decoder stream: every octet handed over in place (no frames)
H3S_DISCARD     equ 9       ; a stream of a type this side does not know: every octet taken and dropped
H3S_BROKEN      equ 10      ; a connection error was reported: every call reports it again

; .flags
H3F_SETTINGS    equ 0x01    ; the control stream's SETTINGS came (it must be first: any other frame first, or a
                            ; second SETTINGS, is refused)
H3F_QPACK_CAP   equ 0x02    ; SETTINGS: QPACK_MAX_TABLE_CAPACITY came (a second is refused)
H3F_FIELD_SIZE  equ 0x04    ; SETTINGS: MAX_FIELD_SECTION_SIZE came
H3F_QPACK_BLOCK equ 0x08    ; SETTINGS: QPACK_BLOCKED_STREAMS came

; The placement table's actions (h3_frame.asm's h3_place: one octet per row and frame type below 16)
H3A_SKIP        equ 0       ; a type this side does not define: its payload skipped (RFC 9114 9)
H3A_PASS        equ 1       ; DATA, HEADERS: FRAME, the payload in place, END
H3A_VALUE       equ 2       ; CANCEL_PUSH, GOAWAY, MAX_PUSH_ID: one varint, FRAME once whole
H3A_PROMISE     equ 3       ; PUSH_PROMISE (a server's, on a request stream): its push ID, FRAME, the section
H3A_UNEXPECTED  equ 4       ; H3_FRAME_UNEXPECTED: not on this stream, not from this side, or HTTP/2's reserved

%endif
