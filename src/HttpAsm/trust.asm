; =============================================================================
; trust.asm - trust stores from files (M3 step 6b): the C ABI's httpasm_trust_store_load (the PEM
; files and directories a caller names), httpasm_trust_store_load_first (the first of a list of
; bundles, else of a list of directories, as SSL_CERT_FILE and SSL_CERT_DIR allow),
; httpasm_trust_store_load_system (that, over the distributions' places) and
; httpasm_trust_store_free. The core's asn1/store.asm holds and searches the anchors; this file
; only reads files into one text and sizes the store to it:
;   1. every file read whole (openat, read, close; a directory's entries by getdents64, names
;      starting with '.' passed over, each other entry read as a file) and appended to one text,
;      a newline after each (a file without a final one must not glue its END line to the next
;      file's BEGIN line), and measured as it lands - its CERTIFICATE blocks counted, their DER
;      summed, every block's syntax checked. A directory entry whose PEM is malformed, or that does
;      not read, is left out (a directory holds what it holds); a file the caller named fails the
;      load. The text is bounded at 64 MiB: a read past it fails the load (-5);
;   2. one malloc for the store (64 octets) and its room, httpasm_trust_store_room's for the
;      counts the files' measurements summed;
;   3. httpasm_trust_store_add_pem over the whole text, once.
; Lines never span files (the newlines), so the whole text's blocks are exactly the files' and its
; measure the sum of theirs: the room holds them, and add_pem cannot run out of it. The text is
; freed before returning. A loaded store is one allocation: httpasm_trust_store_free is free().
; Environment variables are read with secure_getenv (ignored in a setuid or setgid process: a
; caller's SSL_CERT_FILE must not choose a privileged program's trust).
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern secure_getenv

SYS_openat      equ 257
SYS_getdents64  equ 217
AT_FDCWD        equ -100
O_DIRECTORY     equ 0x10000
O_CLOEXEC       equ 0x80000
ENOTDIR         equ 20
DT_DIR          equ 4
TL_TEXT_MAX     equ 64 << 20                ; the text read in all, at most
TL_PATH_MAX     equ 4096                    ; a directory entry's path, its NUL included
TL_CHUNK        equ 1 << 16                 ; the room ensured before each read
TL_DENTS        equ 1 << 15                 ; getdents64's buffer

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
; that hold one, all zero to begin with).
TX_PTR          equ 0
TX_LENGTH       equ 8
TX_CAPACITY     equ 16
TX_COUNT        equ 24                      ; CERTIFICATE blocks in it
TX_DER          equ 32                      ; their DER's octets
TX_SIZE         equ 40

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
; tl_read_file: rdi = a text, rsi = a path (NUL-terminated) -> eax = 0 (the file appended, then a
;   newline), -3 (it does not open or read: a directory among them, read's EISDIR), -5 (memory,
;   or the text past TL_TEXT_MAX). On failure the text is as it was. An interrupted read
;   (EINTR) is made again.
; -----------------------------------------------------------------------------
align 16
tl_read_file:
    push    rbx
    push    r12
    push    r13
    push    r14                             ; (four pushes, 8 more: rsp 16-aligned at the calls)
    sub     rsp, 8
    mov     rbx, rdi                        ; the text
    mov     r12, [rbx + TX_LENGTH]          ; its length before
    mov     rdi, AT_FDCWD
    mov     edx, O_CLOEXEC                  ; (O_RDONLY: 0)
    xor     r10d, r10d
    mov     eax, SYS_openat
    syscall
    test    rax, rax
    js      .unreadable
    mov     r13, rax                        ; the descriptor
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
    add     rsp, 8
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
; tl_read_named: rdi = a text, rsi = a file the caller named (or SSL_CERT_FILE's, or a bundle of
;   load_first's list) -> eax = 0 (appended and measured), -1 (its PEM is malformed: the text as
;   it was), -3 (it does not read), -5 (memory, or the text past its bound).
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
    call    tl_take
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; tl_read_dir: rdi = a text, rsi = a directory's path -> eax = 0 (its entries read: each whose
;   name does not start with '.', and is no directory by its d_type, read as a file and measured -
;   one that does not read (a link to a directory among them), or whose PEM is malformed, left
;   out; so is one whose path would pass TL_PATH_MAX), 1 (the path is no directory: ENOTDIR), -3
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
    call    tl_read_file
    cmp     eax, -5
    je      .memory
    test    eax, eax
    jnz     .entry                          ; unreadable: left out
    mov     rdi, rbx
    mov     rsi, [rbp + RD_MARK]
    call    tl_take                         ; (malformed: cut off again, left out)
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
; tl_finish: rdi = a text, rsi = the error pointer (or NULL), edx = 0 to build the store, or an
;   error -> rax = the store or NULL, *error set when error is not NULL, the text freed.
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
    call    tl_build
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
; -----------------------------------------------------------------------------
LD_TEXT     equ 0                           ; the text (TX_SIZE)
LD_FRAME    equ TX_SIZE                     ; (40: 8 mod 16)

global httpasm_trust_store_load:function (httpasm_trust_store_load.end - httpasm_trust_store_load)
align 16
httpasm_trust_store_load:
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
    lea     rdi, [rbp + LD_TEXT]
    xor     eax, eax
    mov     ecx, TX_SIZE / 8
    rep     stosq                           ; an empty text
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
;   A system's way of finding its trust: the file SSL_CERT_FILE names, or else the first of files
;   that reads; then every directory SSL_CERT_DIR names (':'-separated; those that do not open
;   passed over; set but empty: as if unset), or else - only when no file was read - the first of
;   dirs that opens. A file found whose PEM is malformed fails the load (-1: a damaged bundle
;   trusts nothing); one SSL_CERT_FILE names that does not read gives way to the directories;
;   nothing read at all is -3. Returns as httpasm_trust_store_load does.
; -----------------------------------------------------------------------------
LF_TEXT     equ 0                           ; the text (TX_SIZE)
LF_FOUND    equ TX_SIZE                     ; a file or directory was read
LF_DIRS     equ LF_FOUND + 8                ; the arguments kept
LF_DIR_COUNT equ LF_DIRS + 8
LF_ERROR    equ LF_DIR_COUNT + 8
LF_DIR      equ LF_ERROR + 8                ; one SSL_CERT_DIR entry, NUL-terminated (TL_PATH_MAX)
LF_FRAME    equ LF_DIR + TL_PATH_MAX        ; (4,168: 8 mod 16)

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
    mov     ecx, (TX_SIZE + 8) / 8
    rep     stosq                           ; an empty text, nothing found
    ; the file: SSL_CERT_FILE's alone, or the list's first that reads
    lea     rdi, [tl_ssl_cert_file]
    call    secure_getenv wrt ..plt
    test    rax, rax
    jz      .files
    cmp     byte [rax], 0
    je      .files                          ; set but empty: as if unset
    lea     rdi, [rbp + LF_TEXT]
    mov     rsi, rax
    call    tl_read_named
    jmp     .file_read
.files:
    xor     ebx, ebx
.file:
    cmp     rbx, r15
    jae     .dirs                           ; none reads
    mov     rsi, [r14 + rbx * 8]
    lea     rdi, [rbp + LF_TEXT]
    call    tl_read_named
    inc     rbx
    cmp     eax, -3
    je      .file                           ; not there: the next
.file_read:
    cmp     eax, -3
    je      .dirs                           ; (SSL_CERT_FILE's does not read: the directories may)
    test    eax, eax
    jnz     .finish                         ; malformed (-1) or memory (-5)
    mov     qword [rbp + LF_FOUND], 1
.dirs:
    lea     rdi, [tl_ssl_cert_dir]
    call    secure_getenv wrt ..plt
    test    rax, rax
    jz      .list_dirs
    cmp     byte [rax], 0
    je      .list_dirs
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
    call    tl_read_dir
    cmp     eax, -5
    je      .finish
    test    eax, eax
    jnz     .entry_next                     ; no directory there: passed over
    mov     qword [rbp + LF_FOUND], 1
.entry_next:
    test    r13d, r13d
    jnz     .entry
    jmp     .found
.list_dirs:
    cmp     qword [rbp + LF_FOUND], 0
    jne     .found                          ; a bundle was read: its directory would repeat it
    xor     ebx, ebx
    mov     r12, [rbp + LF_DIRS]
.dir:
    cmp     rbx, [rbp + LF_DIR_COUNT]
    jae     .found
    mov     rsi, [r12 + rbx * 8]
    lea     rdi, [rbp + LF_TEXT]
    call    tl_read_dir
    inc     rbx
    cmp     eax, -5
    je      .finish
    test    eax, eax
    jnz     .dir                            ; not there (or no directory): the next
    mov     qword [rbp + LF_FOUND], 1
.found:
    xor     eax, eax
    cmp     qword [rbp + LF_FOUND], 0
    jne     .finish                         ; (eax 0: the store is built)
    mov     eax, -3                         ; nothing read
.finish:
    lea     rdi, [rbp + LF_TEXT]
    mov     rsi, [rbp + LF_ERROR]
    mov     edx, eax
    call    tl_finish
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
;   /etc/ssl/cert.pem (Alpine) - and their directories, /etc/ssl/certs and /etc/pki/tls/certs.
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
