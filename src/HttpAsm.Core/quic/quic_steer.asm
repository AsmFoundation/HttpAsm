; =============================================================================
; quic/quic_steer.asm - the classic BPF program that brings a server's datagrams to the worker that
; owns their connection (M4 step 6a; docs/DESIGN.md, M4's datapath).
;
; A server runs one worker per core, each with its own UDP socket on the port: every socket joins the
; port's SO_REUSEPORT group (one group per address family), and without help the kernel picks a
; socket for each datagram by a hash of its addresses and ports. That is right for a client's first
; datagrams - the hash is the same for every datagram of a 4-tuple, so a client's Initial, its
; retransmissions and its 0-RTT reach one worker - and wrong for the rest: a client that migrates or
; whose NAT rebinds arrives with another 4-tuple, at another worker. So our connection IDs name their
; worker (quic/quic_cid.asm, config.steer: f = M' x ((worker << S) | r) mod 2^32 in the ID's first
; four octets), and this program, attached to the group with SO_ATTACH_REUSEPORT_CBPF, maps a
; datagram back to the socket of index (f x M) mod 2^32 >> S - the worker, when the sockets joined
; the group in worker order (the kernel appends each at its bind: bind worker 0's first).
;
; The program (11 instructions; the kernel runs it with the UDP payload at offset 0 and takes its
; answer as the socket's index in the group, its own hash for an answer past the group):
;
;   0  ldb  [0]               the first octet
;   1  jset #0x80, 4, 2       the header form: 1 long (to 4), 0 short (to 2)
;   2  ld   [1]               a short header: our ID starts at octet 1 (its length is ours, 8)
;   3  ja   7
;   4  ldb  [5]               a long header: the Destination Connection ID's length
;   5  jeq  #8, 6, 10         only an 8-octet ID can be ours (or map like one)
;   6  ld   [6]               its first four octets
;   7  mul  #M                this start's secret odd multiplier
;   8  rsh  #S                S = 32 - b: b bits name the workers
;   9  ret  a                 an index past the group: the kernel's hash
;  10  ret  #0xffffffff       any other length: the kernel's hash
;
; A long header's 8-octet Destination ID that is not ours - a client's first Initial, its own random
; ID - maps to some index the same way every time (the kernel's hash when that index is past the
; group), so its retransmissions and 0-RTT reach the worker its Initial reached; the IDs that worker
; issues map to it from then on. Classic BPF needs no privilege (an eBPF program, which could decrypt
; QUIC-LB's encrypted IDs, needs CAP_BPF): it hides the worker behind M, which an observer never
; sees and which changes at every start (RFC 9000 9.5: a connection's IDs must not be linkable), but
; does not encrypt it. Footgun: classic BPF ends a program whose load passes the datagram's end with
; 0, so a datagram shorter than 5 octets (a long header's shorter than 10) goes to the group's first
; socket - none is a QUIC packet, and worker 0 drops it.
;
; A leaf: no frame, no secret it branches on (M is only copied into the program).
; =============================================================================
default rel
%include "httpasm_core.inc"

; One classic BPF instruction as Linux's struct sock_filter lays it out (8 octets: the 16-bit code,
; the jumps' offsets when true and false - counted from the next instruction -, the 32-bit constant).
%macro BPF 4
    dw      %1
    db      %2, %3
    dd      %4
%endmacro

; The opcodes (linux/bpf_common.h): class | size | mode, or class | operation | source.
BPF_LDB_ABS     equ 0x30        ; BPF_LD | BPF_B | BPF_ABS: A = the octet at k
BPF_LDW_ABS     equ 0x20        ; BPF_LD | BPF_W | BPF_ABS: A = the big-endian 32 bits at k
BPF_JA          equ 0x05        ; BPF_JMP | BPF_JA: pc += k
BPF_JSET_K      equ 0x45        ; BPF_JMP | BPF_JSET | BPF_K: A & k ? jt : jf
BPF_JEQ_K       equ 0x15        ; BPF_JMP | BPF_JEQ | BPF_K: A == k ? jt : jf
BPF_MUL_K       equ 0x24        ; BPF_ALU | BPF_MUL | BPF_K: A *= k (mod 2^32)
BPF_RSH_K       equ 0x74        ; BPF_ALU | BPF_RSH | BPF_K: A >>= k
BPF_RET_A       equ 0x16        ; BPF_RET | BPF_A: return A
BPF_RET_K       equ 0x06        ; BPF_RET | BPF_K: return k

STEER_MUL       equ 7           ; the instruction whose constant is M
STEER_RSH       equ 8           ; the instruction whose constant is S

section .rodata
align 16
steer_program:
    BPF     BPF_LDB_ABS, 0, 0, 0
    BPF     BPF_JSET_K,  2, 0, 0x80
    BPF     BPF_LDW_ABS, 0, 0, 1
    BPF     BPF_JA,      0, 0, 3
    BPF     BPF_LDB_ABS, 0, 0, 5
    BPF     BPF_JEQ_K,   0, 4, 8
    BPF     BPF_LDW_ABS, 0, 0, 6
    BPF     BPF_MUL_K,   0, 0, 0        ; k = M (written per call)
    BPF     BPF_RSH_K,   0, 0, 0        ; k = S (written per call)
    BPF     BPF_RET_A,   0, 0, 0
    BPF     BPF_RET_K,   0, 0, 0xFFFFFFFF
steer_program_end:
    ; The C ABI's count (httpasm_abi.inc) is this table's: a mismatch stops the build.
    times (steer_program_end - steer_program) - HTTPASM_QUIC_STEER_LENGTH * 8 db 0
    times HTTPASM_QUIC_STEER_LENGTH * 8 - (steer_program_end - steer_program) db 0

section .text

; -----------------------------------------------------------------------------
; int httpasm_quic_steer_program(uint32_t multiplier, uint32_t shift, void *out)
;   The steering program for multiplier M and shift S - the configuration's steer and steer_shift,
;   the same for every worker of a start - written to out as HTTPASM_QUIC_STEER_LENGTH Linux struct
;   sock_filter records (8 octets each), for setsockopt(SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF) with a
;   struct sock_fprog of that length. Returns HTTPASM_QUIC_STEER_LENGTH, or -1 (nothing written) for an
;   even M (it has no inverse: no ID could name a worker), an S outside 1-31 (the program shifts a
;   32-bit value; config_init refuses the same), or a NULL out.
;   In: edi M, esi S, rdx out. A leaf: clobbers rax, rcx, rsi, rdi, r8.
; -----------------------------------------------------------------------------
global httpasm_quic_steer_program:function (httpasm_quic_steer_program.end - httpasm_quic_steer_program)
align 16
httpasm_quic_steer_program:
    test    edi, 1
    jz      .refused                        ; even: no inverse mod 2^32
    lea     eax, [rsi - 1]
    cmp     eax, 30
    ja      .refused                        ; S - 1 outside 0-30: S outside 1-31 (0 wraps high)
    test    rdx, rdx
    jz      .refused
    mov     r8d, edi                        ; M
    lea     rsi, [rel steer_program]
    mov     rdi, rdx
    mov     ecx, HTTPASM_QUIC_STEER_LENGTH  ; one qword per instruction
    rep     movsq
    mov     [rdx + STEER_MUL * 8 + 4], r8d  ; the multiply's k
    lea     eax, [rax + 1]                  ; S again (eax held S - 1)
    mov     [rdx + STEER_RSH * 8 + 4], eax  ; the shift's k
    mov     eax, HTTPASM_QUIC_STEER_LENGTH
    ret
.refused:
    mov     eax, -1
    ret
.end:
