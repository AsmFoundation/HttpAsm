; =============================================================================
; trust.asm - trust stores from files (M3 step 6b): the C ABI's httpasm_trust_store_load (the PEM
; files and directories a caller names), httpasm_trust_store_load_first (the first of a list of
; bundles and all of a list of directories, but for what SSL_CERT_FILE and SSL_CERT_DIR put in their place),
; httpasm_trust_store_load_system (that, over the distributions' places) and
; httpasm_trust_store_free. The core's asn1/store.asm holds and searches the anchors; this file
; only reads files into one text and sizes the store to it:
;   1. every file read whole (openat, read, close; a directory's entries by getdents64, names
;      starting with '.' passed over, each other entry read as a file) and appended to one text,
;      a newline after each (a file without a final one must not glue its END line to the next
;      file's BEGIN line), and measured as it lands - its CERTIFICATE blocks counted, their DER
;      summed, every block's syntax checked. A directory entry whose PEM is malformed, or that does
;      not read, is left out (a directory holds what it holds), and so is one that would hold the load up:
;      a pipe, a device; a file the caller named fails the
;      load. The text is bounded at 64 MiB: a read past it fails the load (-5);
;   2. one malloc for the store (64 octets) and its room, httpasm_trust_store_room's for the
;      counts the files' measurements summed;
;   3. httpasm_trust_store_add_pem over the whole text, once.
; Lines never span files (the newlines), so the whole text's blocks are exactly the files' and its
; measure the sum of theirs: the room holds them, and add_pem cannot run out of it. The text is
; freed before returning. A loaded store is one allocation: httpasm_trust_store_free is free().
; Environment variables are read with secure_getenv (ignored in a setuid or setgid process: a
; caller's SSL_CERT_FILE must not choose a privileged program's trust).
; (M3 step 7d) CRL stores the same way: httpasm_crl_store_load reads CRL files and directories
; through the same reading (tl_read_file, tl_read_dir, tl_read_named), each file turned into
; records as it lands (cl_take: a DER CRL whole, a PEM text's "X509 CRL" blocks decoded - a text
; of DER cannot be concatenated as PEM is), then one malloc for the CRL store and its room
; (cl_build: httpasm_crl_store_room's for the records' counts, each record added);
; httpasm_crl_store_free frees it. Both loaders run tl_load's body, the text's kind (TX_KIND)
; choosing how a file is taken in (tx_take) and what store is built (tl_finish).
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern secure_getenv

SYS_fstat       equ 5
SYS_getdents64  equ 217
SYS_openat      equ 257
SYS_readlinkat  equ 267
AT_FDCWD        equ -100
O_NOCTTY        equ 0x100
O_NONBLOCK      equ 0x800
O_DIRECTORY     equ 0x10000
O_CLOEXEC       equ 0x80000
ENOTDIR         equ 20
DT_DIR          equ 4
DT_LNK          equ 10
ST_MODE         equ 24                      ; struct stat: st_mode
ST_SIZE         equ 48                      ; st_size
ST_OCTETS       equ 144
S_IFMT          equ 0xF000                  ; st_mode's kind of file
S_IFREG         equ 0x8000                  ; a regular one
TL_TEXT_MAX     equ 64 << 20                ; the text read in all, at most
TL_PATH_MAX     equ 4096                    ; a directory entry's path, its NUL included
TL_CHUNK        equ 1 << 16                 ; the room ensured before each read
TL_DENTS        equ 1 << 15                 ; getdents64's buffer
; What a file may be (tl_read_file)
TL_ANY          equ 0                       ; a caller named it: whatever it is, a pipe too
TL_PLACE        equ 1                       ; a place of the system's: a regular file, else as if nothing were there
TL_ENTRY        equ 2                       ; a directory's entry: the same, and among anchors' no larger than the text may be

; TL_STACK_DOWN size, reg32: rsp lowered by exactly size, a page (4,032 octets) at a time, each
; step touching its page - so a frame larger than the guard gap faults on the guard page instead
; of jumping past it into another mapping (the core's HA_STACK_DOWN; the outer library does not
; include httpasm_core.inc). reg32 is a scratch counter.
%macro TL_STACK_DOWN 2
    mov         %2, (%1) / 4032
%%probe:
    test        %2, %2
    jz          %%rest
    sub         rsp, 4032
    or          qword [rsp], 0
    dec         %2
    jmp         %%probe
%%rest:
    sub         rsp, (%1) % 4032
%endmacro

; The text: one growing malloc'd buffer and what its files measured (TX_* offsets in the frames
; that hold one, all zero to begin with). (7d) Of two kinds: an anchors' PEM text (TX_KIND 0, the
; files as they read), or a CRLs' records (TX_CRLS: each file turned, as it lands, into records of
; an 8-octet length and a CRL's DER - cl_take - DER files and PEM texts alike).
TX_PTR          equ 0
TX_LENGTH       equ 8
TX_CAPACITY     equ 16
TX_COUNT        equ 24                      ; CERTIFICATE blocks in it (TX_CRLS: its records)
TX_DER          equ 32                      ; their DER's octets
TX_KIND         equ 40                      ; (7d) 0, or TX_CRLS
TX_ENTRIES      equ 48                      ; (7d) TX_CRLS: the revoked certificates its CRLs list
TX_SIZE         equ 56
TX_CRLS         equ 1

section .rodata
tl_ssl_cert_file:   db "SSL_CERT_FILE", 0
tl_ssl_cert_dir:    db "SSL_CERT_DIR", 0
tl_certificate:     db "CERTIFICATE"
; The distributions' bundles, in Go's order (crypto/x509/root_linux.go), and their directories
; (httpasm_trust_store_load_system hands them to load_first as arrays it builds on its stack:
; absolute addresses in read-only data would need relocations a -z relro library refuses).
tl_file_0:          db "/etc/ssl/certs/ca-certificates.crt", 0                  ; Debian, Ubuntu, Arch, Gentoo
tl_file_1:          db "/etc/pki/tls/certs/ca-bundle.crt", 0                    ; Fedora, RHEL 6
tl_file_2:          db "/etc/ssl/ca-bundle.pem", 0                              ; openSUSE
tl_file_3:          db "/etc/pki/tls/cacert.pem", 0                             ; OpenELEC
tl_file_4:          db "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", 0   ; CentOS, RHEL 7
tl_file_5:          db "/etc/ssl/cert.pem", 0                                   ; Alpine
tl_dir_0:           db "/etc/ssl/certs", 0                                      ; SLES 10 and 11
tl_dir_1:           db "/etc/pki/tls/certs", 0                                  ; Fedora, RHEL
TL_FILES            equ 6
TL_DIRS             equ 2

section .text

; -----------------------------------------------------------------------------
; tl_grow: rdi = a text, rsi = octets wanted past its length -> eax = 0 (capacity >= length +
;   wanted), or -5 (realloc failed: the text as it was). Doubles, from 64 KiB. Unbounded here:
;   tl_read_file bounds the text's length, and so its capacity (twice that, at most).
; -----------------------------------------------------------------------------
align 16
tl_grow:
    push    rbx
    push    r12
    sub     rsp, 8                          ; (two pushes and 8: rsp 16-aligned at the call)
    mov     rbx, rdi
    mov     rax, [rbx + TX_LENGTH]
    add     rax, rsi                        ; the capacity needed (no wrap: both far below 2^62)
    cmp     rax, [rbx + TX_CAPACITY]
    jbe     .enough
    mov     r12, [rbx + TX_CAPACITY]
    add     r12, r12
    mov     ecx, TL_CHUNK
    cmp     r12, rcx
    cmovb   r12, rcx                        ; the first: 64 KiB
    cmp     r12, rax
    cmovb   r12, rax                        ; and never less than needed
    mov     rdi, [rbx + TX_PTR]
    mov     rsi, r12
    call    realloc wrt ..plt
    test    rax, rax
    jz      .refused                        ; (realloc's failure leaves the old buffer as it was)
    mov     [rbx + TX_PTR], rax
    mov     [rbx + TX_CAPACITY], r12
.enough:
    xor     eax, eax
    jmp     .out
.refused:
    mov     eax, -5
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_read_file: rdi = a text, rsi = a path (NUL-terminated), edx = what it may be (TL_ANY, TL_PLACE, TL_ENTRY) -> eax = 0
;   (the file appended, then a newline), -3 (it does not open or read: a directory among them, read's EISDIR; or it is
;   not what it may be), -5 (memory, or the text past TL_TEXT_MAX). On failure the text is as it was. An interrupted read
;   (EINTR) is made again.
;   (C5) What a caller names is read whatever it is, a pipe until its writer closed it. But nobody named what lies in a directory or
;   in the system's places, and there a pipe without a writer would hold the load for good and a device would feed it to its bound: only a
;   regular file counts, as with .NET's loader. It is opened without waiting and asked then: asked by its name before, it could be another
;   file by the open. An anchors' entry of more than TL_TEXT_MAX octets is passed over like one that does not read. A CRLs' fails the load as it
;   did: CRLs do come large, and one that was left out is one that nobody checks against.
; -----------------------------------------------------------------------------
align 16
tl_read_file:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes and the frame: rsp 16-aligned at the calls)
    sub     rsp, ST_OCTETS                  ; what fstat tells
    mov     rbx, rdi                        ; the text
    mov     r15d, edx                       ; what it may be
    mov     r12, [rbx + TX_LENGTH]          ; its length before
    mov     edx, O_CLOEXEC | O_NONBLOCK | O_NOCTTY  ; (O_RDONLY: 0)
    mov     ecx, O_CLOEXEC
    test    r15d, r15d
    cmovz   edx, ecx
    mov     rdi, AT_FDCWD
    xor     r10d, r10d
    mov     eax, SYS_openat
    syscall
    test    rax, rax
    js      .unreadable
    mov     r13, rax                        ; the descriptor
    test    r15d, r15d
    jz      .chunk
    mov     rdi, r13
    mov     rsi, rsp
    mov     eax, SYS_fstat
    syscall
    test    eax, eax
    js      .failed
    mov     eax, [rsp + ST_MODE]
    and     eax, S_IFMT
    cmp     eax, S_IFREG
    jne     .failed
    cmp     r15d, TL_ENTRY
    jne     .chunk
    cmp     qword [rbx + TX_KIND], TX_CRLS
    je      .chunk
    cmp     qword [rsp + ST_SIZE], TL_TEXT_MAX
    ja      .failed
.chunk:
    mov     rdi, rbx
    mov     esi, TL_CHUNK
    call    tl_grow
    test    eax, eax
    jnz     .memory
.read:
    mov     rdi, r13
    mov     rsi, [rbx + TX_PTR]
    add     rsi, [rbx + TX_LENGTH]
    mov     rdx, [rbx + TX_CAPACITY]
    sub     rdx, [rbx + TX_LENGTH]
    xor     eax, eax                        ; SYS_read
    syscall
    cmp     rax, -EINTR
    je      .read
    test    rax, rax
    js      .failed                         ; (a directory: EISDIR)
    jz      .whole
    add     rax, [rbx + TX_LENGTH]
    mov     [rbx + TX_LENGTH], rax
    cmp     rax, TL_TEXT_MAX
    ja      .memory                         ; the text past its bound: the load fails, whatever follows
    jmp     .chunk
.whole:
    mov     rdi, r13
    mov     eax, SYS_close
    syscall
    mov     rax, [rbx + TX_PTR]             ; the newline: the chunk ensured one octet at least
    mov     rcx, [rbx + TX_LENGTH]
    mov     byte [rax + rcx], 10
    inc     qword [rbx + TX_LENGTH]
    xor     eax, eax
    jmp     .out
.memory:
    mov     r14d, -5
    jmp     .close
.failed:
    mov     r14d, -3
.close:
    mov     rdi, r13
    mov     eax, SYS_close
    syscall
    mov     [rbx + TX_LENGTH], r12          ; the text as it was
    mov     eax, r14d
    jmp     .out
.unreadable:
    mov     eax, -3
.out:
    add     rsp, ST_OCTETS
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_measure: rdi = text, rsi = its octets -> eax = 0 with rdx = the CERTIFICATE blocks and
;   rcx = their DER's octets; -1 when a block is malformed. Each block only measured
;   (httpasm_pem_read with no room).
; -----------------------------------------------------------------------------
MS_BLOCK    equ 0                           ; httpasm_pem (32)
MS_FRAME    equ 40                          ; (8 mod 16)

align 16
tl_measure:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, MS_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; the text
    mov     r13, rsi
    xor     r14d, r14d                      ; the offset
    xor     ebx, ebx                        ; certificates
    xor     r15d, r15d                      ; their DER
.block:
    lea     rdi, [rbp + MS_BLOCK]
    lea     rsi, [r12 + r14]
    mov     rdx, r13
    sub     rdx, r14
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_pem_read
    cmp     eax, 1
    je      .done
    cmp     eax, -1
    je      .out
    cmp     qword [rbp + MS_BLOCK + httpasm_pem.label_length], 11
    jne     .next
    mov     rsi, [rbp + MS_BLOCK + httpasm_pem.label]
    lea     rdi, [tl_certificate]
    mov     ecx, 11
    repe    cmpsb
    jne     .next
    inc     rbx
    add     r15, [rbp + MS_BLOCK + httpasm_pem.der_length]
.next:
    add     r14, [rbp + MS_BLOCK + httpasm_pem.end]
    jmp     .block
.done:
    xor     eax, eax
    mov     rdx, rbx
    mov     rcx, r15
.out:
    add     rsp, MS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_take: rdi = a text, rsi = its length before the file just appended -> eax = 0 (the file's
;   part measured and its counts added to the text's), or -1 (its PEM is malformed: the part cut
;   off again, the text as it was).
; -----------------------------------------------------------------------------
align 16
tl_take:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the call)
    mov     rbx, rdi
    mov     r12, rsi
    mov     rdi, [rbx + TX_PTR]
    add     rdi, r12
    mov     rsi, [rbx + TX_LENGTH]
    sub     rsi, r12
    call    tl_measure
    test    eax, eax
    jnz     .malformed
    add     [rbx + TX_COUNT], rdx
    add     [rbx + TX_DER], rcx
    jmp     .out
.malformed:
    mov     [rbx + TX_LENGTH], r12
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tx_take (7d): rdi = a text, rsi = its length before the file just appended -> what tl_take
;   answers for an anchors' text, or cl_take for a CRLs' (TX_KIND): the file taken in by its
;   text's kind. A tail jump: the callee returns to the caller, the stack as it found it.
; -----------------------------------------------------------------------------
align 16
tx_take:
    cmp     qword [rdi + TX_KIND], TX_CRLS
    je      cl_take
    jmp     tl_take

; -----------------------------------------------------------------------------
; cl_take (7d): rdi = a CRLs' text (TX_CRLS), rsi = its length before the file just appended (the
;   file's octets, then tl_read_file's newline) -> eax = 0: the file's CRLs made records in its
;   place - each its DER's length (8 octets) then the DER - and counted in TX_COUNT, TX_ENTRIES and
;   TX_DER: a file whose first octet is a SEQUENCE's is one DER CRL, read whole (httpasm_crl_read:
;   the usual .crl file); any other is a PEM text whose "X509 CRL" blocks (RFC 7468 5) are
;   decoded, blocks of other labels passed over (a text of none: no CRL, no error); a block that
;   decodes to no CRL httpasm_crl_read takes is counted with no entries - the store's add refuses
;   it later, a skipped CRL. -1 (a DER file that is no CRL, or a malformed PEM block) or -5
;   (memory): the file cut off again, the text as it was.
;   A DER file's record: its octets moved up 8 (the length field's room, less the newline's) -
;   from the end down, as they overlap. A PEM text's: every CRL block measured (httpasm_pem_read
;   without room), room grown for their records past the file, each block decoded there with its
;   length before it, then the records moved down over the file (from the start up: they lie
;   above it).
; Frame: an httpasm_crl (a CRL read for its entries), an httpasm_pem (each block), the blocks'
;   count and DER (the room the records want).
; -----------------------------------------------------------------------------
CT_CRL      equ 0                           ; httpasm_crl
CT_PEM      equ CT_CRL + httpasm_crl_size   ; httpasm_pem
CT_BLOCKS   equ CT_PEM + httpasm_pem_size   ; the CRL blocks measured
CT_OCTETS   equ CT_BLOCKS + 8               ; their DER's octets
CT_FRAME    equ CT_OCTETS + 8 + 8           ; (six pushes after the return address: rsp 16-aligned
    times -(CT_FRAME % 16 != 8) db 0        ; at the calls when the frame is 8 mod 16)

align 16
cl_take:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CT_FRAME
    mov     rbp, rsp
    mov     rbx, rdi                        ; the text
    mov     r12, rsi                        ; the file's start
    mov     r13, [rbx + TX_LENGTH]
    sub     r13, r12
    dec     r13                             ; the file's octets (its newline left out)
    jz      .pem                            ; an empty file: a PEM text of no CRL
    mov     rsi, [rbx + TX_PTR]
    cmp     byte [rsi + r12], 0x30
    jne     .pem
    ; ---- a DER file: one CRL, the whole file (httpasm_crl_read refuses octets after it)
    lea     rdi, [rbp + CT_CRL]
    add     rsi, r12
    mov     rdx, r13
    call    httpasm_crl_read
    test    eax, eax
    jnz     .malformed
    mov     rdi, rbx
    mov     esi, 8
    call    tl_grow                         ; (the record's 8, of which the newline gives 1)
    test    eax, eax
    jnz     .memory
    mov     r14, [rbx + TX_PTR]
    add     r14, r12                        ; the record's start (the DER, before the move)
    lea     rsi, [r14 + r13 - 1]            ; the move: from the DER's last octet down
    lea     rdi, [r14 + r13 + 8 - 1]
    mov     rcx, r13
    std
    rep     movsb
    cld                                     ; (the ABI's direction, before anything else runs)
    mov     [r14], r13                      ; its length
    lea     rax, [r12 + r13 + 8]
    mov     [rbx + TX_LENGTH], rax
    inc     qword [rbx + TX_COUNT]
    add     [rbx + TX_DER], r13
    mov     rax, [rbp + CT_CRL + httpasm_crl.entries]
    add     [rbx + TX_ENTRIES], rax
    xor     eax, eax
    jmp     .out
.pem:
    ; ---- a PEM text: its CRL blocks measured first (their records' room), then decoded
    xor     r14d, r14d                      ; the offset in the file
    mov     qword [rbp + CT_BLOCKS], 0
    mov     qword [rbp + CT_OCTETS], 0
.measure:
    call    .block                          ; -> eax: 1 none left, -1 malformed; a block measured
    cmp     eax, 1                          ; otherwise (-2: no room to decode into, its fields
    je      .measured                       ; filled all the same - tl_measure's convention)
    cmp     eax, -1
    je      .malformed
    call    .is_crl
    jne     .measure_next
    inc     qword [rbp + CT_BLOCKS]
    mov     rax, [rbp + CT_PEM + httpasm_pem.der_length]
    add     [rbp + CT_OCTETS], rax
.measure_next:
    add     r14, [rbp + CT_PEM + httpasm_pem.end]
    jmp     .measure
.measured:
    mov     rsi, [rbp + CT_BLOCKS]
    shl     rsi, 3
    add     rsi, [rbp + CT_OCTETS]          ; the records: 8 octets and the DER each
    mov     rdi, rbx
    call    tl_grow
    test    eax, eax
    jnz     .memory
    mov     r15, [rbx + TX_LENGTH]          ; the records made here, past the file and its newline
    xor     r14d, r14d
.decode:
    call    .block
    cmp     eax, 1
    je      .decoded                        ; (-1: never - the same octets measured above)
    call    .is_crl
    jne     .decode_next
    mov     rcx, [rbx + TX_PTR]
    mov     rax, [rbp + CT_PEM + httpasm_pem.der_length]
    mov     [rcx + r15], rax                ; the record's length
    lea     rdi, [rbp + CT_PEM]             ; the block again, decoded into the record
    lea     rsi, [rcx + r12]
    add     rsi, r14
    mov     rdx, r13
    sub     rdx, r14
    lea     rcx, [rcx + r15 + 8]
    mov     r8, rax
    call    httpasm_pem_read
    mov     rcx, [rbx + TX_PTR]
    lea     rdi, [rbp + CT_CRL]             ; its entries (a block that is no CRL: none counted -
    lea     rsi, [rcx + r15 + 8]            ; the store's add refuses it)
    mov     rdx, [rbp + CT_PEM + httpasm_pem.der_length]
    call    httpasm_crl_read
    test    eax, eax
    jnz     .counted
    mov     rax, [rbp + CT_CRL + httpasm_crl.entries]
    add     [rbx + TX_ENTRIES], rax
.counted:
    inc     qword [rbx + TX_COUNT]
    mov     rax, [rbp + CT_PEM + httpasm_pem.der_length]
    add     [rbx + TX_DER], rax
    lea     r15, [r15 + rax + 8]
.decode_next:
    add     r14, [rbp + CT_PEM + httpasm_pem.end]
    jmp     .decode
.decoded:
    ; the records moved down over the file (forward: they lie above it), the text's end after them
    mov     rcx, r15
    sub     rcx, [rbx + TX_LENGTH]          ; their octets
    mov     rsi, [rbx + TX_PTR]
    lea     rdi, [rsi + r12]
    add     rsi, [rbx + TX_LENGTH]
    lea     rax, [r12 + rcx]
    rep     movsb
    mov     [rbx + TX_LENGTH], rax
    xor     eax, eax
    jmp     .out
.memory:
    mov     eax, -5
    jmp     .cut
.malformed:
    mov     eax, -1
.cut:
    mov     [rbx + TX_LENGTH], r12          ; the file cut off: the text as it was
.out:
    add     rsp, CT_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; .block: the PEM block at the file's offset r14 measured into the frame's httpasm_pem
; (httpasm_pem_read with no room) -> eax as httpasm_pem_read answers (-2 for a block measured: no
; room to decode it into; 1 none left; -1 malformed). (Called from cl_take's body:
; rbp its frame, the stack 16-aligned again at the call inside by the call's own 8 and the pad.)
.block:
    sub     rsp, 8
    lea     rdi, [rbp + CT_PEM]
    mov     rsi, [rbx + TX_PTR]
    add     rsi, r12
    add     rsi, r14
    mov     rdx, r13
    sub     rdx, r14
    xor     ecx, ecx
    xor     r8d, r8d
    call    httpasm_pem_read
    add     rsp, 8
    ret

; .is_crl: ZF set when the frame's block is labeled "X509 CRL" (RFC 7468 5's label). A leaf:
; clobbers rax, rcx, rsi.
.is_crl:
    cmp     qword [rbp + CT_PEM + httpasm_pem.label_length], 8
    jne     .is_crl_out
    mov     rsi, [rbp + CT_PEM + httpasm_pem.label]
    mov     rax, [rsi]
    mov     rcx, 'X509 CRL'
    cmp     rax, rcx
.is_crl_out:
    ret

; -----------------------------------------------------------------------------
; tl_read_named: rdi = a text, rsi = a file the caller named (or SSL_CERT_FILE's, or a bundle of
;   load_first's list), edx = TL_ANY for the one, TL_PLACE for the others -> eax = 0 (appended and measured), -1 (its PEM is
;   malformed: the text as it was), -3 (it does not read, or is none that may be read), -5 (memory, or the text past its bound).
; -----------------------------------------------------------------------------
align 16
tl_read_named:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     r12, [rbx + TX_LENGTH]
    call    tl_read_file
    test    eax, eax
    jnz     .out
    mov     rdi, rbx
    mov     rsi, r12
    call    tx_take
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_read_dir: rdi = a text, rsi = a directory's path -> eax = 0 (its entries read: each whose
;   name does not start with '.', and is no directory by its d_type, read as a file and measured -
;   one that does not read (a link to a directory among them), (C5) that is no regular file or too large (TL_ENTRY), or whose PEM is malformed, left
;   out; so is one whose path would pass TL_PATH_MAX, and (C5) a link to another entry of the directory, which is read by itself: a Debian's
;   directory has every root twice so, by its name and by its hash's), 1 (the path is no directory: ENOTDIR), -3
;   (it does not open: missing, unreadable, empty, or too long to name its entries), -5 (memory,
;   or the text past its bound: the load fails). An interrupted getdents64 (EINTR) is made again;
;   another error ends the listing with what it had read.
; -----------------------------------------------------------------------------
RD_PATH     equ 0                           ; the entry's path (TL_PATH_MAX)
RD_DENTS    equ RD_PATH + TL_PATH_MAX       ; getdents64's buffer (malloc'd)
RD_BASE     equ RD_DENTS + 8                ; the directory's part of the path, with its '/'
RD_FD       equ RD_BASE + 8
RD_FILLED   equ RD_FD + 8                   ; the octets getdents64 gave
RD_AT       equ RD_FILLED + 8               ; the record walked
RD_MARK     equ RD_AT + 8                   ; the text's length before an entry
RD_FRAME    equ RD_MARK + 8 + 8             ; (8 mod 16)

align 16
tl_read_dir:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    TL_STACK_DOWN RD_FRAME, eax
    mov     rbp, rsp
    mov     rbx, rdi                        ; the text
    mov     r12, rsi                        ; the directory
    ; its path copied, a '/' after it (unless it ends in one)
    xor     ecx, ecx
.copy:
    movzx   eax, byte [r12 + rcx]
    test    eax, eax
    jz      .copied
    cmp     rcx, TL_PATH_MAX - 2
    jae     .unopened                       ; a path too long to name its entries
    mov     [rbp + RD_PATH + rcx], al
    inc     rcx
    jmp     .copy
.copied:
    test    rcx, rcx
    jz      .unopened                       ; "": no directory
    cmp     byte [rbp + RD_PATH + rcx - 1], '/'
    je      .based
    mov     byte [rbp + RD_PATH + rcx], '/'
    inc     rcx
.based:
    mov     [rbp + RD_BASE], rcx
    mov     rdi, AT_FDCWD
    mov     rsi, r12
    mov     edx, O_DIRECTORY | O_CLOEXEC
    xor     r10d, r10d
    mov     eax, SYS_openat
    syscall
    cmp     rax, -ENOTDIR
    je      .not_dir
    test    rax, rax
    js      .unopened
    mov     [rbp + RD_FD], rax
    mov     edi, TL_DENTS
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbp + RD_DENTS], rax
.fill:
    mov     rdi, [rbp + RD_FD]
    mov     rsi, [rbp + RD_DENTS]
    mov     edx, TL_DENTS
    mov     eax, SYS_getdents64
    syscall
    cmp     rax, -EINTR
    je      .fill
    test    rax, rax
    jle     .listed                         ; the end (0), or an error: what was read stands
    mov     [rbp + RD_FILLED], rax
    mov     qword [rbp + RD_AT], 0
.entry:
    mov     rax, [rbp + RD_AT]
    cmp     rax, [rbp + RD_FILLED]
    jae     .fill
    mov     r13, [rbp + RD_DENTS]
    add     r13, rax                        ; a linux_dirent64: ino, off, reclen (16), type (18), name (19)
    movzx   ecx, word [r13 + 16]
    add     [rbp + RD_AT], rcx
    cmp     byte [r13 + 19], '.'
    je      .entry                          ; ".", "..", hidden files
    cmp     byte [r13 + 18], DT_DIR
    je      .entry
    cmp     byte [r13 + 18], DT_LNK         ; (a file system that does not tell: read as it is, once more than it need be)
    jne     .path
    ; Where the link leads, into the room that the entry's path is made in next: without a '/' it is an entry of this directory - to be passed
    ; over, unless that one is hidden and so read by nobody. Cut short, or not to be had, it is read and judged by that.
    mov     rdi, [rbp + RD_FD]
    lea     rsi, [r13 + 19]
    mov     rcx, [rbp + RD_BASE]
    lea     rdx, [rbp + RD_PATH + rcx]
    mov     r10d, TL_PATH_MAX
    sub     r10, rcx
    mov     eax, SYS_readlinkat
    syscall
    test    rax, rax
    jle     .path
    mov     rdi, [rbp + RD_BASE]
    lea     rdi, [rbp + RD_PATH + rdi]
    cmp     byte [rdi], '.'
    je      .path
    mov     rcx, rax
    mov     al, '/'
    repne   scasb
    jne     .entry
.path:
    ; the entry's path: the base, its name, a NUL
    mov     rdi, [rbp + RD_BASE]
    lea     rsi, [r13 + 19]
.name:
    movzx   eax, byte [rsi]
    cmp     rdi, TL_PATH_MAX - 1
    jae     .entry                          ; too long: left out
    mov     [rbp + RD_PATH + rdi], al
    inc     rdi
    inc     rsi
    test    eax, eax
    jnz     .name
    mov     rax, [rbx + TX_LENGTH]
    mov     [rbp + RD_MARK], rax
    mov     rdi, rbx
    lea     rsi, [rbp + RD_PATH]
    mov     edx, TL_ENTRY
    call    tl_read_file
    cmp     eax, -5
    je      .memory
    test    eax, eax
    jnz     .entry                          ; unreadable: left out
    mov     rdi, rbx
    mov     rsi, [rbp + RD_MARK]
    call    tx_take                         ; (malformed: cut off again, left out; -5 too, its
    cmp     eax, -5                         ; part cut off, but the load then fails: memory)
    je      .memory
    jmp     .entry
.listed:
    xor     r14d, r14d
    jmp     .release
.memory:
    mov     r14d, -5
.release:
    mov     rdi, [rbp + RD_DENTS]
    call    free wrt ..plt
    mov     rdi, [rbp + RD_FD]
    mov     eax, SYS_close
    syscall
    mov     eax, r14d
    jmp     .out
.no_memory:
    mov     rdi, [rbp + RD_FD]
    mov     eax, SYS_close
    syscall
    mov     eax, -5
    jmp     .out
.not_dir:
    mov     eax, 1
    jmp     .out
.unopened:
    mov     eax, -3
.out:
    lea     rsp, [rbp + RD_FRAME]
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_build: rdi = a text (its files read and measured) -> rax = a store holding its certificates
;   (one malloc: the store, then its room, sized by httpasm_trust_store_room for the text's
;   counts), or NULL with edx = the error (-5: memory). The counts bound the room: at most one
;   CERTIFICATE block per 60 octets of a 64 MiB text, so it never passes 64 bits. init takes the
;   room (448 octets at the least hold its index) and add_pem fills it exactly (lines never span
;   files: the whole text's blocks are the files' own, each measured).
; -----------------------------------------------------------------------------
align 16
tl_build:
    push    rbx
    push    r12
    push    r13                             ; (three pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     rdi, [rbx + TX_COUNT]
    mov     rsi, [rbx + TX_DER]
    call    httpasm_trust_store_room
    mov     r12, rax
    lea     rdi, [rax + httpasm_trust_store_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .memory
    mov     r13, rax
    mov     rdi, r13
    lea     rsi, [r13 + httpasm_trust_store_size]
    mov     rdx, r12
    call    httpasm_trust_store_init
    mov     rdi, r13
    mov     rsi, [rbx + TX_PTR]
    mov     rdx, [rbx + TX_LENGTH]
    call    httpasm_trust_store_add_pem
    test    rax, rax
    js      .refused                        ; (never: above; a store init refused would answer -2)
    mov     rax, r13
    xor     edx, edx
    jmp     .out
.refused:
    mov     r12, rax
    mov     rdi, r13
    call    free wrt ..plt
    xor     eax, eax
    mov     edx, r12d
    jmp     .out
.memory:
    xor     eax, eax
    mov     edx, -5
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; cl_build (7d): rdi = a CRLs' text (its files read, their CRLs made records) -> rax = a store
;   holding them (one malloc: the store, then its room, httpasm_crl_store_room's for the text's
;   counts), or NULL with edx = -5 (memory). Each record added in turn (httpasm_crl_store_add): a
;   CRL held already passed over (0), one add refuses (-1: it does not read; -3: RFC 5280 forbids
;   its use) counted in store->skipped; -2 never - the room is the counts' own (a record that is
;   no CRL counted no entries, and add keeps nothing of it). The counts bound the room: 64 MiB of
;   text hold fewer records and entries than would pass 64 bits.
; -----------------------------------------------------------------------------
align 16
cl_build:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; (five pushes: rsp 16-aligned at the calls)
    mov     rbx, rdi
    mov     rdi, [rbx + TX_COUNT]
    mov     rsi, [rbx + TX_ENTRIES]
    mov     rdx, [rbx + TX_DER]
    call    httpasm_crl_store_room
    mov     r12, rax
    lea     rdi, [rax + httpasm_crl_store_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .memory
    mov     r13, rax
    mov     rdi, r13
    lea     rsi, [r13 + httpasm_crl_store_size]
    mov     rdx, r12
    call    httpasm_crl_store_init          ; (0: the room holds the buckets - 704 octets, the
                                            ; least store_room answers, hold its 16)
    xor     r14d, r14d                      ; the record's offset
.record:
    cmp     r14, [rbx + TX_LENGTH]
    jae     .built
    mov     rax, [rbx + TX_PTR]
    mov     rdx, [rax + r14]                ; its DER's octets
    lea     rsi, [rax + r14 + 8]
    lea     r14, [r14 + rdx + 8]
    mov     rdi, r13
    call    httpasm_crl_store_add
    test    eax, eax
    jns     .record                         ; added (1), or held already (0)
    inc     dword [r13 + httpasm_crl_store.skipped]
    jmp     .record
.built:
    mov     rax, r13
    xor     edx, edx
    jmp     .out
.memory:
    xor     eax, eax
    mov     edx, -5
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_finish: rdi = a text, rsi = the error pointer (or NULL), edx = 0 to build the store, or an
;   error -> rax = the store or NULL, *error set when error is not NULL, the text freed. (7d) The
;   store its text's kind: an anchors' (tl_build) or a CRLs' (cl_build).
; -----------------------------------------------------------------------------
align 16
tl_finish:
    push    rbx
    push    r12
    push    r13
    push    r14                             ; (four pushes, 8 more: rsp 16-aligned at the calls)
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, rsi
    xor     r13d, r13d                      ; the store: none yet
    mov     r14d, edx
    test    edx, edx
    jnz     .report
    cmp     qword [rbx + TX_KIND], TX_CRLS
    je      .crls
    call    tl_build
    jmp     .built
.crls:
    call    cl_build                        ; (rdi: the text still)
.built:
    mov     r13, rax
    mov     r14d, edx
.report:
    test    r12, r12
    jz      .free_text
    mov     [r12], r14d
.free_text:
    mov     rdi, [rbx + TX_PTR]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     rax, r13
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; httpasm_trust_store *httpasm_trust_store_load(const char *const *paths, size_t count, int *error)
;   A store of every certificate in the files and directories named (each path a directory, read
;   as tl_read_dir does, or else a PEM file). A named file that does not read, or whose PEM is
;   malformed, fails the load (-3, -1); so does a directory that does not open (-3). Returns the
;   store (httpasm_trust_store_free it), or NULL with *error (when error is not NULL) the
;   reason: -1, -3, or -5 (memory, or more than 64 MiB of text). On success *error is 0.
;   (7d: tl_load's body, an anchors' text.)
; -----------------------------------------------------------------------------
global httpasm_trust_store_load:function (httpasm_trust_store_load.end - httpasm_trust_store_load)
align 16
httpasm_trust_store_load:
    xor     ecx, ecx                        ; an anchors' text (TX_KIND 0)
    jmp     tl_load
.end:

; -----------------------------------------------------------------------------
; httpasm_crl_store *httpasm_crl_store_load(const char *const *paths, size_t count, int *error)
;   (7d) A CRL store of every CRL in the files and directories named, as httpasm_trust_store_load
;   reads anchors: each path a directory (its entries not starting with '.' read as files; one
;   that does not read, or holds no CRL it can take - a DER that is no CRL, a malformed PEM block -
;   left out) or else a file - a DER CRL (its first octet a SEQUENCE's: the whole file one CRL) or a
;   PEM text whose "X509 CRL" blocks are its CRLs (other blocks passed over). A named file that does
;   not read (-3), a named DER that is no CRL or PEM text with a malformed block (-1), or a named
;   directory that does not open (-3) fails the load. One malloc holds the store and its room,
;   httpasm_crl_store_room's for what was read; each CRL added (httpasm_crl_store_add), one held
;   already passed over, one add refuses (-1, -3) counted in store->skipped. Returns the store
;   (httpasm_crl_store_free it), or NULL with *error (when error is not NULL) the reason: -1, -3, or
;   -5 (memory, or more than 64 MiB read). On success *error is 0. (tl_load's body, a CRLs' text.)
; -----------------------------------------------------------------------------
global httpasm_crl_store_load:function (httpasm_crl_store_load.end - httpasm_crl_store_load)
align 16
httpasm_crl_store_load:
    mov     ecx, TX_CRLS
    jmp     tl_load
.end:

; -----------------------------------------------------------------------------
; void httpasm_crl_store_free(httpasm_crl_store *store)
;   (7d) A loaded CRL store freed: it is one allocation. NULL does nothing (free's own rule).
; -----------------------------------------------------------------------------
global httpasm_crl_store_free:function (httpasm_crl_store_free.end - httpasm_crl_store_free)
align 16
httpasm_crl_store_free:
    jmp     free wrt ..plt
.end:

; -----------------------------------------------------------------------------
; tl_load (7d: the body httpasm_trust_store_load had): rdi = paths, rsi = count, rdx = error, ecx =
;   the text's kind (0 anchors, TX_CRLS) -> rax = the store or NULL, as the loaders answer: each
;   path a directory (tl_read_dir), or else a named file (tl_read_named), the first failure ending
;   the reading; then tl_finish (the store built by its kind, the error reported, the text freed).
;   Entered by a jump from either loader: the stack as their callers left it.
; -----------------------------------------------------------------------------
LD_TEXT     equ 0                           ; the text (TX_SIZE)
LD_FRAME    equ TX_SIZE                     ; (56: 8 mod 16)

align 16
tl_load:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, LD_FRAME
    mov     rbp, rsp
    mov     r12, rdi                        ; paths
    mov     r13, rsi                        ; count
    mov     r14, rdx                        ; error
    mov     r15d, ecx                       ; the kind (kept across the zeroing's rcx)
    lea     rdi, [rbp + LD_TEXT]
    xor     eax, eax
    mov     ecx, TX_SIZE / 8
    rep     stosq                           ; an empty text
    mov     [rbp + LD_TEXT + TX_KIND], r15
    xor     ebx, ebx
.path:
    cmp     rbx, r13
    jae     .read
    mov     r15, [r12 + rbx * 8]
    lea     rdi, [rbp + LD_TEXT]
    mov     rsi, r15
    call    tl_read_dir
    cmp     eax, 1
    jne     .dir_done
    lea     rdi, [rbp + LD_TEXT]            ; no directory: a file
    mov     rsi, r15
    mov     edx, TL_ANY
    call    tl_read_named
.dir_done:
    test    eax, eax
    jnz     .finish
    inc     rbx
    jmp     .path
.read:
    xor     eax, eax
.finish:
    lea     rdi, [rbp + LD_TEXT]
    mov     rsi, r14
    mov     edx, eax
    call    tl_finish
    add     rsp, LD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; httpasm_trust_store *httpasm_trust_store_load_first(const char *const *files, size_t file_count,
;                                                     const char *const *dirs, size_t dir_count,
;                                                     int *error)
;   A system's way of finding its trust, in two halves that count both, as they do for its other programs (C5: OpenSSL, .NET's handler, Go):
;   - a file: the first of files that reads, or, where SSL_CERT_FILE is set, the one that it names;
;   - directories: all of dirs, or, where SSL_CERT_DIR is set, those that it names (':'-separated; empty names and those that do not open
;     passed over).
;   A variable that is set takes its half's place whatever it names, "" too, which names nothing, and leaves the other half as it is: Debian's bundle
;   is a file of /etc/ssl/certs, and goes on counting where SSL_CERT_DIR names another directory. Go has it so; OpenSSL and .NET do wherever
;   OPENSSLDIR/cert.pem leads to the bundle, as on Debian, Ubuntu 24.04, Alpine and Fedora (tests/interop/roots holds .NET's handler beside ours).
;   A file found whose PEM is malformed fails the load (-1: a damaged bundle trusts nothing). An anchor in none of it is -3, never a
;   store of none: a program would hear of every server that it is not trusted, and of nothing that says why. Returns as httpasm_trust_store_load does.
; -----------------------------------------------------------------------------
LF_TEXT     equ 0                           ; the text (TX_SIZE)
LF_DIRS     equ TX_SIZE                     ; the arguments kept
LF_DIR_COUNT equ LF_DIRS + 8
LF_ERROR    equ LF_DIR_COUNT + 8
LF_DIR      equ LF_ERROR + 8                ; one SSL_CERT_DIR entry, NUL-terminated (TL_PATH_MAX)
LF_FRAME    equ LF_DIR + TL_PATH_MAX + 8    ; (8 mod 16)
    times -(LF_FRAME % 16 != 8) db 0

global httpasm_trust_store_load_first:function (httpasm_trust_store_load_first.end - httpasm_trust_store_load_first)
align 16
httpasm_trust_store_load_first:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    TL_STACK_DOWN LF_FRAME, eax
    mov     rbp, rsp
    mov     r14, rdi                        ; files
    mov     r15, rsi                        ; file_count
    mov     [rbp + LF_DIRS], rdx
    mov     [rbp + LF_DIR_COUNT], rcx
    mov     [rbp + LF_ERROR], r8
    lea     rdi, [rbp + LF_TEXT]
    xor     eax, eax
    mov     ecx, TX_SIZE / 8
    rep     stosq                           ; an empty text
    ; the file: SSL_CERT_FILE's alone, or the list's first that reads
    lea     rdi, [tl_ssl_cert_file]
    call    secure_getenv wrt ..plt
    test    rax, rax
    jz      .files
    lea     rdi, [rbp + LF_TEXT]
    mov     rsi, rax                        ; ("": nothing opens by that name)
    mov     edx, TL_PLACE
    call    tl_read_named
    jmp     .file_read
.files:
    xor     ebx, ebx
.file:
    cmp     rbx, r15
    jae     .dirs                           ; none reads
    mov     rsi, [r14 + rbx * 8]
    lea     rdi, [rbp + LF_TEXT]
    mov     edx, TL_PLACE
    call    tl_read_named
    inc     rbx
    cmp     eax, -3
    je      .file                           ; not there: the next
.file_read:
    cmp     eax, -3
    je      .dirs                           ; (SSL_CERT_FILE's does not read: the directories may)
    test    eax, eax
    jnz     .finish                         ; malformed (-1) or memory (-5)
.dirs:
    lea     rdi, [tl_ssl_cert_dir]
    call    secure_getenv wrt ..plt
    test    rax, rax
    jz      .list_dirs
    mov     r12, rax                        ; the variable: each ':'-separated entry in turn
.entry:
    xor     ecx, ecx
.entry_char:
    movzx   eax, byte [r12]
    test    eax, eax
    jz      .entry_end
    inc     r12
    cmp     eax, ':'
    je      .entry_end
    cmp     ecx, TL_PATH_MAX - 1
    jae     .entry_char                     ; too long: its tail dropped (it will not open)
    mov     [rbp + LF_DIR + rcx], al
    inc     ecx
    jmp     .entry_char
.entry_end:
    mov     byte [rbp + LF_DIR + rcx], 0
    mov     r13d, eax                       ; the separator met: ':' or the end (0)
    test    ecx, ecx
    jz      .entry_next                     ; an empty entry
    lea     rdi, [rbp + LF_TEXT]
    lea     rsi, [rbp + LF_DIR]
    call    tl_read_dir                     ; (no directory there: passed over)
    cmp     eax, -5
    je      .finish
.entry_next:
    test    r13d, r13d
    jnz     .entry
    jmp     .found
.list_dirs:
    xor     ebx, ebx
    mov     r12, [rbp + LF_DIRS]
.dir:
    cmp     rbx, [rbp + LF_DIR_COUNT]
    jae     .found
    mov     rsi, [r12 + rbx * 8]
    lea     rdi, [rbp + LF_TEXT]
    call    tl_read_dir                     ; (not there, or no directory: the next)
    inc     rbx
    cmp     eax, -5
    je      .finish
    jmp     .dir
.found:
    xor     eax, eax                        ; (the store is built)
.finish:
    lea     rdi, [rbp + LF_TEXT]
    mov     rsi, [rbp + LF_ERROR]
    mov     edx, eax
    call    tl_finish
    test    rax, rax
    jz      .out
    cmp     dword [rax + httpasm_trust_store.count], 0
    jne     .out
    mov     rdi, rax                        ; nothing was read, or nothing of it is an anchor
    call    free wrt ..plt
    mov     rcx, [rbp + LF_ERROR]
    xor     eax, eax
    test    rcx, rcx
    jz      .out
    mov     dword [rcx], -3
.out:
    lea     rsp, [rbp + LF_FRAME]
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; httpasm_trust_store *httpasm_trust_store_load_system(int *error)
;   httpasm_trust_store_load_first over the distributions' bundles, in Go's order -
;   /etc/ssl/certs/ca-certificates.crt (Debian, Ubuntu, Arch, Gentoo), /etc/pki/tls/certs/
;   ca-bundle.crt (Fedora, RHEL 6), /etc/ssl/ca-bundle.pem (openSUSE), /etc/pki/tls/cacert.pem
;   (OpenELEC), /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem (CentOS, RHEL 7),
;   /etc/ssl/cert.pem (Alpine) - and over their directories, /etc/ssl/certs and /etc/pki/tls/certs, where a root may lie beside the bundle: a
;   container's mount puts it there.
;   The lists are built on the stack (their addresses known only at run time).
; -----------------------------------------------------------------------------
SL_FILES    equ 0                           ; TL_FILES pointers
SL_DIRS     equ SL_FILES + TL_FILES * 8     ; TL_DIRS pointers
SL_FRAME    equ SL_DIRS + TL_DIRS * 8 + 8   ; (72: 8 mod 16)

global httpasm_trust_store_load_system:function (httpasm_trust_store_load_system.end - httpasm_trust_store_load_system)
align 16
httpasm_trust_store_load_system:
    sub     rsp, SL_FRAME
    lea     rax, [tl_file_0]
    mov     [rsp + SL_FILES], rax
    lea     rax, [tl_file_1]
    mov     [rsp + SL_FILES + 8], rax
    lea     rax, [tl_file_2]
    mov     [rsp + SL_FILES + 16], rax
    lea     rax, [tl_file_3]
    mov     [rsp + SL_FILES + 24], rax
    lea     rax, [tl_file_4]
    mov     [rsp + SL_FILES + 32], rax
    lea     rax, [tl_file_5]
    mov     [rsp + SL_FILES + 40], rax
    lea     rax, [tl_dir_0]
    mov     [rsp + SL_DIRS], rax
    lea     rax, [tl_dir_1]
    mov     [rsp + SL_DIRS + 8], rax
    mov     r8, rdi                         ; error
    lea     rdi, [rsp + SL_FILES]
    mov     esi, TL_FILES
    lea     rdx, [rsp + SL_DIRS]
    mov     ecx, TL_DIRS
    call    httpasm_trust_store_load_first
    add     rsp, SL_FRAME
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_trust_store_free(httpasm_trust_store *store)
;   Frees a store httpasm_trust_store_load, _load_first or _load_system made (one allocation);
;   NULL does nothing. Footgun: never a store the caller init'ed over its own room.
; -----------------------------------------------------------------------------
global httpasm_trust_store_free:function (httpasm_trust_store_free.end - httpasm_trust_store_free)
align 16
httpasm_trust_store_free:
    jmp     free wrt ..plt
.end:
