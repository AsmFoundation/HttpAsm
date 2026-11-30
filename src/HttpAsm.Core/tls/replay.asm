; =============================================================================
; tls/replay.asm - the 0-RTT replay filter (RFC 9846 8, 8.2, 8.3; docs/DESIGN.md M2 4e): a
; record of the ClientHellos whose early data a server accepted, kept by a key taken only from
; their validated parts (the engine's: the PSK binder it verified, 8.2's advice), in memory the
; caller gives, shared by every connection and thread of one server process. A hello's 0-RTT
; passes when it is fresh - its expected arrival time (the ticket's creation time plus the
; client's view of the ticket's age, 8.3) within the tolerance of now - and its key was not
; recorded before; it is recorded then, in the same call.
;
; The record: 64-bit slots, each 0 (free) or a key's 48-bit fingerprint (its first six octets)
; under a 16-bit generation tag (1..65535: 0 is a free slot's). A generation lasts twice the
; tolerance, and a slot is live in its own generation and the next: a hello is fresh at most a
; tolerance either side of its expected arrival, so its replays come at most two tolerances (one
; generation) after it, while its slot lives one generation at least. A check at generation g
; counts the tags of g - 1, g and g + 1 as live: g + 1 is a thread whose clock read a moment
; later, across a generation's boundary, and recorded under its own generation - taken for a
; free slot, it would be overwritten, and both threads could accept the same hello (two fresh
; checks of one hello are at most two tolerances, one generation, apart, so no other tag can be
; a live slot's). A key's slots are one cache line of eight, at the place its octets 6..13 pick.
; A check scans the line (a live slot with the fingerprint: a replay), takes the line's first
; free slot (0, or a tag no longer live) by compare-and-swap against the value the scan judged
; free - lost to another thread, it scans again - and then scans the line once more: two threads
; inserting one key at the same moment,
; into different slots, each find the other's and both refuse, so a replay is never accepted,
; whatever the interleaving. The tags wrap after 65,535 generations: a slot untouched that long
; may pass for live for a generation (a slot unavailable, never a replay accepted).
;
; Refusals, each meaning "no 0-RTT" and never a failed handshake (8.2 allows a filter false
; positives only so): a replay; a stale or future hello; a line with no free slot (the caller
; sized the filter too small for its rate); the first generation after init (8.2: a filter that
; starts now cannot know what it would have recorded before it, and a replay of a hello that
; arrived just before the start stays fresh for up to two tolerances); a clock behind the start;
; a key under 14 octets. A 48-bit fingerprint collides with another key's with probability 2^-48
; per live slot in its line: a refused 0-RTT, nothing worse.
;
; One filter per process: processes and machines that share ticket keys each accept a hello's
; 0-RTT once (RFC 9846 8's minimum, "at most once per server instance"). Nothing here is secret
; (binders are sent in the clear), and the code touches only the filter's memory.
; =============================================================================
default rel
%include "httpasm_core.inc"

section .text

; -----------------------------------------------------------------------------
; int httpasm_tls13_replay_init(httpasm_tls13_replay *filter, size_t size, uint64_t tolerance,
;                               uint64_t now)
;   A filter in filter[0..size) (the header, then (size - 64) / 8 slots rounded down to a power
;   of two, all free), accepting hellos whose expected arrival is within `tolerance` milliseconds
;   of the time a check is given (RFC 9846 8.3: about ten seconds suits clients on the Internet),
;   started at `now` (milliseconds, the clock the checks will be given: the engine's
;   configuration's time source). Returns 0, or -1 (nothing written) for a size under
;   HTTPASM_TLS_REPLAY_MIN or a tolerance of 0 or over HTTPASM_TLS_REPLAY_TOLERANCE_MAX. A leaf:
;   clobbers rax, rcx, rdx, rdi, r8, r9, r10.
;   Not thread-safe against checks of the same filter: init it before any connection uses it.
;   Footgun: a filter is sized for the rate of 0-RTT hellos it must hold - each lives up to two
;   generations, four tolerances - and a full line refuses 0-RTT (a server under a flood of
;   distinct hellos falls back to 1-RTT, never to accepting replays).
; -----------------------------------------------------------------------------
global httpasm_tls13_replay_init:function (httpasm_tls13_replay_init.end - httpasm_tls13_replay_init)
align 16
httpasm_tls13_replay_init:
    mov     eax, -1
    cmp     rsi, HTTPASM_TLS_REPLAY_MIN
    jb      .done                           ; not even one line of slots
    lea     r8, [rdx - 1]
    cmp     r8, HTTPASM_TLS_REPLAY_TOLERANCE_MAX
    jae     .done                           ; 0 (wraps to the top) or over the bound
    mov     r10, rcx                        ; (rcx is the shift's count below)
    lea     r8, [rsi - HTTPASM_TLS_REPLAY_HEADER]
    shr     r8, 3                           ; whole slots: 8 at least
    bsr     rcx, r8
    mov     r8d, 1
    shl     r8, cl                          ; rounded down to a power of two: a mask picks a line
    mov     [rdi + httpasm_tls13_replay.start], r10
    mov     [rdi + httpasm_tls13_replay.tolerance], rdx
    add     rdx, rdx
    mov     [rdi + httpasm_tls13_replay.generation], rdx
    lea     rax, [r8 - 1]
    mov     [rdi + httpasm_tls13_replay.mask], rax
    xor     eax, eax
    mov     [rdi + httpasm_tls13_replay.reserved], rax
    mov     [rdi + httpasm_tls13_replay.reserved + 8], rax
    mov     [rdi + httpasm_tls13_replay.reserved + 16], rax
    mov     [rdi + httpasm_tls13_replay.reserved + 24], rax
    add     rdi, HTTPASM_TLS_REPLAY_HEADER
    mov     rcx, r8
    rep     stosq                           ; every slot free (rax = 0)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls13_replay_check(httpasm_tls13_replay *filter, const uint8_t *key, size_t length,
;                                uint64_t expected, uint64_t now)
;   May this hello's 0-RTT be accepted? key[0..length): at least 14 octets that only this hello
;   has, taken from its validated parts (the engine passes the PSK binder it verified; 8.2: never
;   an unvalidated binder, which an attacker could vary); expected: the hello's expected arrival
;   time (8.3); now: the clock's time (both milliseconds, the clock init's `now` came from).
;   Returns 0 when it may (fresh, not recorded before, and recorded now), or 1 when it may not
;   (a replay, not fresh, the line full, the filter's first generation, a clock behind the
;   filter's start, a key too short): the caller then refuses 0-RTT, and only that. Thread-safe:
;   any number of threads may check one filter at once (see the header for why a key racing
;   itself is refused on both sides). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11; rbx, r12 and
;   r13 kept.
; -----------------------------------------------------------------------------
global httpasm_tls13_replay_check:function (httpasm_tls13_replay_check.end - httpasm_tls13_replay_check)
align 16
httpasm_tls13_replay_check:
    push    rbx
    push    r12
    push    r13
    cmp     rdx, 14
    jb      .refused                        ; too short to give a line and a fingerprint
    ; the clock: past the filter's first generation, and not behind its start (8.2)
    mov     r9, r8
    sub     r9, [rdi + httpasm_tls13_replay.start]
    jb      .refused                        ; behind the start: a clock set back
    cmp     r9, [rdi + httpasm_tls13_replay.generation]
    jb      .refused                        ; the first generation: what came before is unknown
    ; fresh: the expected arrival within the tolerance of now, either side (8.3)
    mov     r9, r8
    sub     r9, rcx
    jae     .distance
    neg     r9                              ; expected after now: its distance ahead
.distance:
    cmp     r9, [rdi + httpasm_tls13_replay.tolerance]
    ja      .refused
    ; the tags: this generation's, (g mod 65535) + 1, and the one before's (0 marks a free slot,
    ; so no tag is 0)
    mov     rax, r8
    xor     edx, edx
    div     qword [rdi + httpasm_tls13_replay.generation]   ; g = now / generation
    xor     edx, edx
    mov     ecx, 65535
    div     rcx                             ; rdx = g mod 65535
    lea     r11, [rdx + 1]                  ; the current tag
    mov     r9, rdx                         ; the previous: ((g - 1) mod 65535) + 1
    test    r9, r9
    jnz     .tags
    mov     r9d, 65535
.tags:
    ; the fingerprint (octets 0..5), the slot's value (the tag above it), the line (octets 6..13)
    mov     r12, [rsi]
    shl     r12, 16
    shr     r12, 16
    mov     rbx, r11
    shl     rbx, 48
    or      rbx, r12
    mov     rcx, [rsi + 6]
    and     rcx, [rdi + httpasm_tls13_replay.mask]
    and     rcx, -8                         ; the line's first slot: eight slots, one cache line
    lea     rcx, [rdi + HTTPASM_TLS_REPLAY_HEADER + rcx * 8]
    ; the next generation's tag, live too (the header: a thread whose clock read a moment later);
    ; rdi, the filter, is not needed past the line's address
    lea     rdi, [r11 + 1]
    cmp     rdi, 65535
    jbe     .scan
    mov     edi, 1                          ; (65535 + 1 wraps to 1: no tag is 0)
.scan:
    xor     r8d, r8d                        ; the first free slot's address (0: none yet)
    xor     edx, edx
.slot:
    mov     r10, [rcx + rdx * 8]
    test    r10, r10
    jz      .free
    mov     rsi, r10
    shr     rsi, 48                         ; its tag
    cmp     rsi, r11
    je      .live
    cmp     rsi, r9
    je      .live
    cmp     rsi, rdi
    jne     .free                           ; two generations old or more: free to take
.live:
    shl     r10, 16
    shr     r10, 16
    cmp     r10, r12
    je      .refused                        ; recorded already: a replay
    jmp     .next
.free:
    test    r8, r8
    jnz     .next
    lea     r8, [rcx + rdx * 8]             ; the first free slot
    mov     r13, r10                        ; and the very value it was judged free by: the swap
                                            ; expects it (a finding of the thread test: reading the
                                            ; slot again here could see the live entry another thread
                                            ; just wrote, and the swap would replace it - both then
                                            ; accepted one hello)
.next:
    inc     edx
    cmp     edx, 8
    jb      .slot
    test    r8, r8
    jz      .refused                        ; no free slot in the line
    mov     rax, r13
    lock cmpxchg [r8], rbx
    jne     .scan                           ; another thread took it first: look again
    ; recorded; the line once more: the same fingerprint in another live slot is a thread that
    ; inserted this key at the same moment, and both then refuse
    xor     edx, edx
.again:
    lea     r10, [rcx + rdx * 8]
    cmp     r10, r8
    je      .again_next                     ; our own
    mov     r10, [r10]
    test    r10, r10
    jz      .again_next
    mov     rsi, r10
    shr     rsi, 48
    cmp     rsi, r11
    je      .again_live
    cmp     rsi, r9
    je      .again_live
    cmp     rsi, rdi
    jne     .again_next
.again_live:
    shl     r10, 16
    shr     r10, 16
    cmp     r10, r12
    je      .refused
.again_next:
    inc     edx
    cmp     edx, 8
    jb      .again
    xor     eax, eax                        ; accepted, and recorded
    jmp     .done
.refused:
    mov     eax, 1
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
