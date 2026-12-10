# A server in assembly

[The first server](hello.md) again, in NASM: the same calls through `httpasm.inc`, with the System V calling
convention.

<!-- file: hello.asm -->
```nasm
; =============================================================================
; hello.asm - the first server in assembly: one handler answering every request, over HTTP/1.1 and
; HTTP/2 with prior knowledge, until Ctrl+C or SIGTERM. The same calls as hello.c, through httpasm.inc.
;
; Run: ./hello-asm [port]   (8080 by default; 0: any free port, printed)
; =============================================================================
default rel
%include "httpasm.inc"

extern atoi, dprintf, memset, sigemptyset, sigaddset, pthread_sigmask, sigwait

SIGINT          equ 2
SIGTERM         equ 15
SIG_BLOCK       equ 0

; main's frame: the server's options, a signal set, two ints.
F_OPTIONS       equ 0                                   ; httpasm_server_options (112 octets)
F_SIGNALS       equ F_OPTIONS + httpasm_server_options_size   ; a sigset_t (128 octets)
F_ERROR         equ F_SIGNALS + 128                     ; int: create's error
F_RECEIVED      equ F_ERROR + 4                         ; int: the signal sigwait took
F_SIZE          equ (F_RECEIVED + 4 + 15) / 16 * 16     ; a multiple of 16: calls stay aligned

section .rodata
body:           db "Hello from HttpAsm", 10
BODY_LENGTH     equ $ - body
type_name:      db "content-type"
type_value:     db "text/plain"
listening:      db "listening on port %u", 10, 0
not_created:    db "hello-asm: the server was not created (%d)", 10, 0
not_started:    db "hello-asm: the server did not start (%d)", 10, 0

section .text

; -----------------------------------------------------------------------------
; hello: the handler - void hello(void *context, httpasm_exchange *exchange). Called on the worker that
; read the request; answers 200 with a content-type field before it returns.
;   In: rdi = context (unused), rsi = the exchange. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
hello:
    sub     rsp, 40                                     ; an httpasm_field (32 octets), rsp 16-aligned
    lea     rax, [type_name]
    mov     [rsp + httpasm_field.name], rax
    lea     rax, [type_value]
    mov     [rsp + httpasm_field.value], rax
    mov     dword [rsp + httpasm_field.name_length], 12
    mov     dword [rsp + httpasm_field.value_length], 10
    mov     dword [rsp + httpasm_field.id], 0           ; id and flags: 0 (the library finds the id)
    mov     dword [rsp + httpasm_field.reserved], 0
    mov     rdi, rsi                                    ; the exchange
    mov     esi, 200                                    ; the status
    mov     rdx, rsp                                    ; the fields, 1 of them
    mov     ecx, 1
    lea     r8, [body]                                  ; the body
    mov     r9d, BODY_LENGTH
    call    httpasm_exchange_respond wrt ..plt          ; copies everything before it returns
    add     rsp, 40
    ret

; -----------------------------------------------------------------------------
; main(argc, argv): blocks SIGINT and SIGTERM (before the workers exist, so they inherit the mask),
; starts the server, waits for a signal, stops it.
; -----------------------------------------------------------------------------
global main
main:
    push    rbx                                         ; the server
    push    r12                                         ; argc
    push    r13                                         ; argv - three pushes: rsp is 16-aligned
    sub     rsp, F_SIZE
    mov     r12d, edi
    mov     r13, rsi

    lea     rdi, [rsp + F_SIGNALS]
    call    sigemptyset wrt ..plt
    lea     rdi, [rsp + F_SIGNALS]
    mov     esi, SIGINT
    call    sigaddset wrt ..plt
    lea     rdi, [rsp + F_SIGNALS]
    mov     esi, SIGTERM
    call    sigaddset wrt ..plt
    mov     edi, SIG_BLOCK
    lea     rsi, [rsp + F_SIGNALS]
    xor     edx, edx
    call    pthread_sigmask wrt ..plt

    ; The options: zero fields take their defaults; a handler, and the port.
    lea     rdi, [rsp + F_OPTIONS]
    xor     esi, esi
    mov     edx, httpasm_server_options_size
    call    memset wrt ..plt
    lea     rax, [hello]
    mov     [rsp + F_OPTIONS + httpasm_server_options.handler], rax
    mov     eax, 8080
    cmp     r12d, 1
    jle     .port
    mov     rdi, [r13 + 8]                              ; argv[1]
    call    atoi wrt ..plt
.port:
    mov     [rsp + F_OPTIONS + httpasm_server_options.port], ax

    lea     rdi, [rsp + F_OPTIONS]
    lea     rsi, [rsp + F_ERROR]
    call    httpasm_server_create wrt ..plt
    test    rax, rax
    jz      .not_created
    mov     rbx, rax
    mov     rdi, rbx
    call    httpasm_server_start wrt ..plt
    test    eax, eax
    jnz     .not_started

    mov     rdi, rbx
    call    httpasm_server_port wrt ..plt
    mov     edi, 1                                      ; stdout, unbuffered: dprintf writes at once
    lea     rsi, [listening]
    movzx   edx, ax
    xor     eax, eax                                    ; a variadic call: no vector registers
    call    dprintf wrt ..plt

    lea     rdi, [rsp + F_SIGNALS]
    lea     rsi, [rsp + F_RECEIVED]
    call    sigwait wrt ..plt

    mov     rdi, rbx
    call    httpasm_server_stop wrt ..plt               ; in-flight exchanges get up to 5 s
    mov     rdi, rbx
    call    httpasm_server_destroy wrt ..plt
    xor     eax, eax
    jmp     .out

.not_started:
    mov     edx, eax                                    ; start's -errno
    mov     edi, 2
    lea     rsi, [not_started]
    xor     eax, eax
    call    dprintf wrt ..plt
    mov     rdi, rbx
    call    httpasm_server_destroy wrt ..plt
    mov     eax, 1
    jmp     .out
.not_created:
    mov     edi, 2
    lea     rsi, [not_created]
    mov     edx, [rsp + F_ERROR]
    xor     eax, eax
    call    dprintf wrt ..plt
    mov     eax, 1
.out:
    add     rsp, F_SIZE
    pop     r13
    pop     r12
    pop     rbx
    ret

section .note.GNU-stack noalloc noexec nowrite progbits
```

## How it works

- **`httpasm.inc`** declares the functions as `extern`s and, through `httpasm_abi.inc`, every structure as a
  `struc` with the same offsets as `httpasm.h`: `httpasm_server_options.handler`, `httpasm_field.name`,
  `httpasm_server_options_size`.
- **Calls go through the PLT** (`wrt ..plt`), as calls from position-independent code into a shared library
  do; `default rel` makes every memory operand relative to the instruction pointer.
- **The handler is a plain function** with the System V convention: the context in rdi, the exchange in rsi.
  It builds its one field on its own stack, which `httpasm_exchange_respond` copies before it returns.
- **The stack stays 16-aligned at every call**, as the convention requires: three pushes after the return
  address, then a frame that is a multiple of 16.

## Build and try it

```sh
nasm -f elf64 -I <HttpAsm>/src/HttpAsm/include/ -I <HttpAsm>/src/HttpAsm.Core/include/ hello.asm -o hello-asm.o
gcc hello-asm.o -L <dir of libhttpasm.so> -lhttpasm -Wl,-rpath,<dir of libhttpasm.so> -o hello-asm
./hello-asm 8080 &
curl --http2-prior-knowledge http://127.0.0.1:8080/
kill -INT %1
```

```output
listening on port 8080
Hello from HttpAsm
```

See [The NASM interface](../reference/nasm.md) for the functions `httpasm.inc` does not declare yet.
