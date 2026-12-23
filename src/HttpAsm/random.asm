; =============================================================================
; random.asm - what the core asks of its caller, as the library gives it: random octets, the wall clock and (M5's client,
; C4g) memory. The C ABI's httpasm_random: octets from the kernel's random number generator,
; for TLS's randoms, ephemeral keys and ticket keys: getrandom(2) with no flags (the urandom
; source, which blocks only until the kernel's pool is first initialized at boot, then never).
;
; getrandom can return fewer octets than asked (a request over 32 MiB - 1, or a signal arriving
; once some were copied) or -EINTR (a signal before any): the rest is asked for again until the
; buffer is full. A kernel or a seccomp filter that refuses the call (ENOSYS, EPERM) fails it
; with that error: no weaker source is substituted, since /dev/urandom would need a descriptor
; the same sandbox may refuse, and hiding the refusal would be worse. A filter answering "error
; 0" makes getrandom return 0 octets, forever: that is -EIO, not a spin.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

SYS_getrandom   equ 318
; EIO (5): driver.inc's since M4 step 6b (the UDP datapath's: a route that cannot segment)

section .text

; -----------------------------------------------------------------------------
; int httpasm_random(void *buffer, size_t length)
;   Fills buffer[0..length) with random octets (length 0 does nothing). Returns 0, or -errno
;   when the kernel refused (-ENOSYS: no getrandom; -EPERM: a seccomp filter; -EFAULT: a bad
;   buffer; -EIO: a filter that answers with no octets and no error): the buffer is then
;   partly filled at most and must not be used.
; -----------------------------------------------------------------------------
global httpasm_random:function (httpasm_random.end - httpasm_random)
align 16
httpasm_random:
    mov     r8, rdi                         ; the next octet to fill (syscall keeps r8, r9)
    mov     r9, rsi                         ; octets left
.more:
    test    r9, r9
    jz      .full
    mov     rdi, r8
    mov     rsi, r9
    xor     edx, edx                        ; flags: none (the urandom source)
    mov     eax, SYS_getrandom
    syscall
    test    rax, rax
    js      .refused
    jz      .nothing
    add     r8, rax
    sub     r9, rax
    jmp     .more
.refused:
    cmp     rax, -EINTR
    je      .more                           ; a signal came before any octet: ask again
    ret                                     ; -errno
.nothing:
    mov     eax, -EIO
    ret
.full:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_tls_random(void *context, uint8_t *out, size_t length)
;   httpasm_random as the TLS engine's random source (httpasm_tls_random_fn: the core makes no
;   system call, so a configuration carries its source; this is the library's). context is not
;   used. Returns 0, or httpasm_random's -errno (the handshake then ends with internal_error).
;   (M4 step 9) ha_tls_random is the same entry, hidden: the library's own code takes its address
;   PC-relatively (client_quic.asm's QUIC configuration), which an exported - preemptible - symbol's
;   cannot be in a shared object.
; -----------------------------------------------------------------------------
global httpasm_tls_random:function (httpasm_tls_random.end - httpasm_tls_random)
global ha_tls_random:function hidden (httpasm_tls_random.end - ha_tls_random)
align 16
ha_tls_random:
httpasm_tls_random:
    mov     rdi, rsi
    mov     rsi, rdx
    jmp     httpasm_random
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_tls_time(void *context)
;   The wall clock as the TLS engine's clock (httpasm_tls_time_fn, 4e: the core makes no system
;   call, so a configuration carries its clock; this is the library's): CLOCK_REALTIME in
;   milliseconds since the Unix epoch, or 0 when it cannot be read (the engine then makes, takes
;   and offers no ticket). Tickets outlive processes and cross machines, whose monotonic clocks
;   share nothing, so a wall clock; the precise one, since a ticket's age is judged to the
;   millisecond and the call is made once a ticket. context is not used. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_tls_time:function (httpasm_tls_time.end - httpasm_tls_time)
align 16
httpasm_tls_time:
    sub     rsp, 24                         ; struct timespec (16); rsp 16-aligned at the call
    mov     edi, CLOCK_REALTIME
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    test    eax, eax
    jnz     .none
    mov     rax, [rsp]                      ; seconds
    imul    rax, rax, 1000
    mov     rcx, [rsp + 8]                  ; nanoseconds, below 10^9
    mov     edx, 0x431BDE83                 ; / 10^6: the reciprocal ceil(2^50 / 10^6), exact for
    imul    rcx, rdx                        ; every count below 10^9 (the error stays under one
    shr     rcx, 50                         ; unit there)
    add     rax, rcx
    jmp     .done
.none:
    xor     eax, eax
.done:
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; void *httpasm_quic_room(void *context, void *memory, size_t octets)
;   (M5's client, C4g) The heap as a QUIC connection's memory for stream data that comes out of order (httpasm_quic_room_fn: the
;   core allocates nothing, so a configuration carries its source; this is the library's). memory NULL: malloc's answer
;   for the octets; else memory goes to free, and the answer means nothing. context is not used. Clobbers the
;   caller-saved registers. ha_quic_room is the same entry, hidden, as ha_tls_random is.
; -----------------------------------------------------------------------------
global httpasm_quic_room:function (httpasm_quic_room.end - httpasm_quic_room)
global ha_quic_room:function hidden (httpasm_quic_room.end - ha_quic_room)
align 16
ha_quic_room:
httpasm_quic_room:
    mov     rdi, rsi
    test    rsi, rsi
    jnz     .back
    mov     rdi, rdx
    jmp     malloc wrt ..plt                ; (tail calls, both)
.back:
    jmp     free wrt ..plt
.end:
