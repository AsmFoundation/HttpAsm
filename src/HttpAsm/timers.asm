; =============================================================================
; timers.asm - a worker's QUIC timers (M4 step 6b; docs/DESIGN.md, M4's datapath): a 4-ary min-heap of the
; worker's QUIC connections ordered by their deadline (httpasm_quic_deadline: microseconds on CLOCK_MONOTONIC), so
; the worker's wait ends at the earliest one and each turn expires exactly the connections whose time came.
;
; Why a heap: what an HTTP/1.1 or HTTP/2 connection is waited for takes from some tenths of a second to minutes, and nobody minds
; 64 ms more, so those stand in a wheel (clock.asm). A QUIC connection's next deadline is anything
; from a pacer's microseconds to an idle timeout's minutes, it is kept to the microsecond, and it moves at nearly every call: only a priority queue
; keeps the earliest at hand without a walk. Four children per node instead of two: half the levels, and a node's
; children sit side by side in the array, so a sift down reads four keys a level where a binary heap reads two keys
; on twice as many levels (the d-ary heap's known trade, d = 4 the usual best for timer loads that move keys more
; often than they pop them).
;
; Each connection holds its own position (qconn.heap_index, HA_HEAP_NONE when out) and its key (qconn.deadline), so
; setting or removing one is O(log4 n) with no search. The array is sized once, at the worker's start, to the
; worker's connection cap: an insert never grows it and never fails (the driver refuses a connection past the cap
; before it exists). No allocation, no system call: leaves of the worker's loop.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

section .text

; -----------------------------------------------------------------------------
; ha_heap_set: a connection's deadline becomes rdx - inserted when it was not in the heap, moved towards the root or
; the leaves when it was; UINT64_MAX (httpasm_quic_deadline's "no timer") takes it out.
;   In: rdi = the heap (struc qheap), rsi = the connection, rdx = its deadline (us). Keeps rdi. Clobbers rax, rcx,
;   rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_heap_set:function hidden (ha_heap_set.end - ha_heap_set)
align 16
ha_heap_set:
    cmp     rdx, -1
    je      ha_heap_remove                  ; no deadline: out of the heap (a tail call; rdi, rsi as given)
    mov     eax, [rsi + qconn.heap_index]
    mov     r8, [rsi + qconn.deadline]      ; the old key (meaningless when it was not in the heap)
    mov     [rsi + qconn.deadline], rdx
    cmp     eax, HA_HEAP_NONE
    jne     .in_heap
    ; Not in the heap: appended at the end, then up to its place. (count < capacity: the driver refuses a
    ; connection past the cap before it exists, and the cap sized the array.)
    mov     eax, [rdi + qheap.count]
    lea     ecx, [rax + 1]
    mov     [rdi + qheap.count], ecx
    mov     rcx, [rdi + qheap.items]
    mov     [rcx + rax*8], rsi
    mov     [rsi + qconn.heap_index], eax
    jmp     heap_up                         ; (a tail call: rdi the heap, eax the position)
.in_heap:
    cmp     rdx, r8
    jb      heap_up                         ; earlier than before: towards the root
    ja      heap_down                       ; later: towards the leaves
    ret                                     ; the same: nothing moves
.end:

; -----------------------------------------------------------------------------
; ha_heap_remove: a connection leaves the heap (it ends, or has no timer any more); nothing when it was not in it.
; The last item takes its place and moves from there, up or down - one of the two finds it in place already.
;   In: rdi = the heap, rsi = the connection. Keeps rdi. Clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_heap_remove:function hidden (ha_heap_remove.end - ha_heap_remove)
align 16
ha_heap_remove:
    mov     eax, [rsi + qconn.heap_index]
    cmp     eax, HA_HEAP_NONE
    je      .out
    mov     dword [rsi + qconn.heap_index], HA_HEAP_NONE
    mov     qword [rsi + qconn.deadline], -1
    mov     ecx, [rdi + qheap.count]
    dec     ecx
    mov     [rdi + qheap.count], ecx
    cmp     eax, ecx
    je      .out                            ; it was the last item: no hole to fill
    mov     rdx, [rdi + qheap.items]
    mov     r8, [rdx + rcx*8]               ; the last item fills the hole
    mov     [rdx + rax*8], r8
    mov     [r8 + qconn.heap_index], eax
    ; The filler came from another branch: it may belong above the hole or below it. heap_up keeps rdi and puts it
    ; where it belongs on the way up; heap_down then starts from that position (its own index, re-read).
    push    r8
    call    heap_up
    pop     r8
    mov     eax, [r8 + qconn.heap_index]
    jmp     heap_down                       ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_heap_top: the connection whose deadline comes first, or 0 for an empty heap.
;   In: rdi = the heap. Out: rax. A leaf: clobbers rax only.
; -----------------------------------------------------------------------------
global ha_heap_top:function hidden (ha_heap_top.end - ha_heap_top)
align 16
ha_heap_top:
    xor     eax, eax
    cmp     dword [rdi + qheap.count], 0
    je      .out
    mov     rax, [rdi + qheap.items]
    mov     rax, [rax]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; heap_up: the item at position eax climbs while its parent's deadline is later; each parent it passes moves down a
; level into the hole, its heap_index following; the item lands in the last hole.
;   In: rdi = the heap, eax = the position. Keeps rdi. Clobbers rax, rcx, rdx, r9-r11.
; -----------------------------------------------------------------------------
align 16
heap_up:
    mov     r9, [rdi + qheap.items]
    mov     r10, [r9 + rax*8]               ; the item
    mov     r11, [r10 + qconn.deadline]     ; its key
.climb:
    test    eax, eax
    jz      .placed                         ; the root
    lea     ecx, [rax - 1]
    shr     ecx, 2                          ; the parent: (i - 1) / 4
    mov     rdx, [r9 + rcx*8]
    cmp     [rdx + qconn.deadline], r11
    jbe     .placed                         ; the parent comes first (or at the same time): in place
    mov     [r9 + rax*8], rdx               ; the parent down into the hole
    mov     [rdx + qconn.heap_index], eax
    mov     eax, ecx
    jmp     .climb
.placed:
    mov     [r9 + rax*8], r10
    mov     [r10 + qconn.heap_index], eax
    ret

; -----------------------------------------------------------------------------
; heap_down: the item at position eax sinks while one of its up to four children's deadline is earlier: the earliest
; child moves up into the hole each level, its heap_index following; the item lands in the last hole.
;   In: rdi = the heap, eax = the position. Keeps rdi. Clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
align 16
heap_down:
    mov     r9, [rdi + qheap.items]
    mov     r10, [r9 + rax*8]               ; the item (its key read from it at each level: L1 holds it)
.sink:
    lea     ecx, [rax*4 + 1]                ; the first child: 4i + 1 (i < count, the cap far below 2^30: no wrap)
    cmp     ecx, [rdi + qheap.count]
    jae     .placed                         ; no child: a leaf
    ; The children run from ecx to min(ecx + 4, count) - 1, esi that end; r8d is the earliest child's position and
    ; rdx its deadline as the others are compared (r11 each one's).
    lea     esi, [rcx + 4]
    cmp     esi, [rdi + qheap.count]
    jbe     .bounded
    mov     esi, [rdi + qheap.count]
.bounded:
    mov     r8d, ecx
    mov     rdx, [r9 + rcx*8]
    mov     rdx, [rdx + qconn.deadline]
.scan:
    inc     ecx
    cmp     ecx, esi
    jae     .chosen
    mov     r11, [r9 + rcx*8]
    mov     r11, [r11 + qconn.deadline]
    cmp     r11, rdx
    jae     .scan                           ; not earlier than the earliest so far
    mov     r8d, ecx
    mov     rdx, r11
    jmp     .scan
.chosen:
    cmp     rdx, [r10 + qconn.deadline]
    jae     .placed                         ; no child is earlier: the item stays here
    mov     rdx, [r9 + r8*8]                ; the earliest child up into the hole
    mov     [r9 + rax*8], rdx
    mov     [rdx + qconn.heap_index], eax
    mov     eax, r8d
    jmp     .sink
.placed:
    mov     [r9 + rax*8], r10
    mov     [r10 + qconn.heap_index], eax
    ret
