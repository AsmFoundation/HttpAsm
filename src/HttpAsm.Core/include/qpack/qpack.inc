; =============================================================================
; qpack/qpack.inc - QPACK's state as the core keeps it (RFC 9204; M4 step 7a): one block of caller memory per decoder
; (httpasm_qpack_decoder_size / _init), opaque to the C ABI. Everything is found from the block's own address, so it
; holds no pointer to itself and may live anywhere.
;
; The decoder's block: this 128-octet header; the decoder stream's queue (HA_QPACK_QUEUE octets of instructions not
; yet handed to the caller); the ring (ring_mask + 1 dwords: each live entry's offset in the data area, at its
; absolute index modulo the ring); the blocked streams (max_blocked records of HA_QPACK_BLOCKED_RECORD octets: each
; blocked stream's ID and the Required Insert Count its section waits for); the scratch area (max_capacity octets: an
; encoder instruction's strings decoded there before the entry is placed); the data area (2 * max_capacity + 64
; octets).
;
; An entry in the data area, as HPACK's (include/hpack/hpack.inc): dd name length, dd value length, dd field id, the
; name, the value - a 12-octet header, less than the 32 octets RFC 9204 3.2.1 counts for each entry, so the entries'
; data never exceeds .size, nor .size the capacity. Entries are appended at .end and evicted from .first (the oldest);
; an append that does not fit before .data_cap moves the live entries to the front (qd_compact): after one, at least
; max_capacity + 64 octets are free, so any entry that fits the table fits the data area, and a compaction happens at
; most once per max_capacity octets appended.
;
; Absolute indices (RFC 9204 3.2.4): the first entry inserted is 0; .inserted is the Insert Count (the next entry's
; index), .dropped the entries evicted (the oldest live entry's index). A live entry's ring slot is its absolute index
; & .ring_mask: the ring has more slots than the table can hold entries (max_capacity / 32), so live entries never
; share one.
; =============================================================================
%ifndef HTTPASM_QPACK_INC
%define HTTPASM_QPACK_INC

struc qpdec
    .size:          resd 1  ; the entries' size, RFC 9204 3.2.1: name + value + 32 each
    .capacity:      resd 1  ; the table's capacity now: the encoder's Set Dynamic Table Capacity (0 at first)
    .max_capacity:  resd 1  ; the SETTINGS_QPACK_MAX_TABLE_CAPACITY this side advertised; the memory's size
    .max_entries:   resd 1  ; RFC 9204 4.5.1.1's MaxEntries: floor(.max_capacity / 32)
    .data_cap:      resd 1  ; the data area's octets: 2 * .max_capacity + 64
    .ring_mask:     resd 1  ; ring slots - 1 (a power of two above .max_entries)
    .first:         resd 1  ; the data offset of the oldest live entry
    .end:           resd 1  ; the data offset past the newest
    .ring_offset:   resd 1  ; the ring's offset from the block's start
    .blocked_offset: resd 1 ; the blocked streams' array's
    .scratch_offset: resd 1 ; the scratch area's
    .data_offset:   resd 1  ; the data area's
    .max_blocked:   resd 1  ; the SETTINGS_QPACK_BLOCKED_STREAMS this side advertised
    .blocked_count: resd 1  ; streams blocked now (their IDs first in the array)
    .queue_length:  resd 1  ; octets in the decoder stream's queue
    .flags:         resd 1  ; QD_BROKEN once an error was answered
    .inserted:      resq 1  ; the Insert Count: entries inserted so far
    .dropped:       resq 1  ; entries evicted so far
    .known:         resq 1  ; the Known Received Count the encoder has been told (acknowledgments and increments
                            ; queued: RFC 9204 2.1.4)
    .reserved:      resq 5
endstruc

; The encoder's block (httpasm_qpack_encoder_size / _init): this 128-octet header - the decoder's layout for every field
; the table's code reads (qd_entry, qd_evict_to, qd_compact, qd_reserve and qd_commit read .size to .dropped: one tested
; table serves both sides; qpack.asm checks the offsets as it assembles) -; the ring; the outstanding sections
; (max_sections records of HA_QPACK_SECTION octets, oldest first: each field section sent with dynamic references and
; not yet acknowledged or cancelled); the encoder stream's queue (2 * max_capacity + 64 octets); the data area
; (2 * max_capacity + 64 octets).
struc qpenc
    .size:            resd 1  ; as qpdec's: the entries' size, RFC 9204 3.2.1
    .capacity:        resd 1  ; the capacity this encoder set with Set Dynamic Table Capacity (0 until the peer's settings)
    .max_capacity:    resd 1  ; the most this side will use: what the memory was sized for
    .max_entries:     resd 1  ; (unused: the peer's MaxEntries may pass 32 bits, .peer_entries holds it)
    .data_cap:        resd 1
    .ring_mask:       resd 1
    .first:           resd 1
    .end:             resd 1
    .ring_offset:     resd 1
    .sections_offset: resd 1  ; (qpdec's .blocked_offset) the outstanding sections' records
    .queue_offset:    resd 1  ; (qpdec's .scratch_offset) the encoder stream's queue
    .data_offset:     resd 1
    .max_sections:    resd 1  ; (qpdec's .max_blocked) the records' room
    .sections:        resd 1  ; (qpdec's .blocked_count) outstanding now
    .queue_length:    resd 1  ; octets queued for the encoder stream
    .flags:           resd 1  ; QD_BROKEN once a decoder instruction was refused; QE_SETTINGS
    .inserted:        resq 1  ; the Insert Count: entries inserted so far
    .dropped:         resq 1  ; entries evicted so far
    .known:           resq 1  ; the Known Received Count (RFC 9204 2.1.4): from acknowledgments and increments
    .queue_cap:       resd 1  ; the queue's octets
    .peer_blocked:    resd 1  ; the peer's SETTINGS_QPACK_BLOCKED_STREAMS (0 until its settings: RFC 9204 5's default)
    .peer_entries:    resq 1  ; RFC 9204 4.5.1.1's MaxEntries: the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY / 32
    .options:         resd 1  ; the caller's HTTPASM_QPACK_HUFFMAN, _DYNAMIC and _INDEX_ALL
    .reserved:        resd 5
endstruc

HA_QPACK_HEADER         equ 128     ; the decoder's queue, the encoder's ring start here
HA_QPACK_QUEUE          equ 256     ; the decoder stream's queue: one instruction is at most 10 octets
HA_QPACK_ENTRY_HEADER   equ 12      ; the octets before an entry's name in the data area
HA_QPACK_ENTRY_OVERHEAD equ 32      ; RFC 9204 3.2.1: what each entry adds to the table's size
HA_QPACK_INSTRUCTION    equ 10      ; the longest decoder instruction: a 62-bit stream ID after a 6-bit prefix
HA_QPACK_BLOCKED_RECORD equ 16      ; a blocked stream: dq stream, dq the Required Insert Count it waits for
HA_QPACK_SECTION        equ 24      ; an outstanding section: dq stream, dq its Required Insert Count, dq its smallest
                                    ; absolute index referenced
HA_QPACK_SECTION_PREFIX equ 20      ; the most a section's prefix takes: two integers of up to 62 bits (10 octets each)

QD_BROKEN               equ 1       ; an error was answered: the peer's state is no longer known, nothing more is taken
QE_SETTINGS             equ 2       ; (encoder) the peer's settings came: httpasm_qpack_encoder_settings takes them once

%endif
