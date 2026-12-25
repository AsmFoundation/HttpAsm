"""rivals.py COOKIES.ASM KIND - turns a copy of src/HttpAsm/cookies.asm into another design of the store, for cookies.sh to measure beside the one that is:
its readers wait for writers, and for each other or not.
  spin     a request's cookies are read under the store's own lock, which writers take too
  rwlock   under a pthread_rwlock_t: readers together, a writer alone
A store without a cookie answers by its count in both, as the real one does. Every text it replaces must be there once: when the
source has moved on, it stops and names what is gone, so that no rival is measured that is not one."""
import sys
from pathlib import Path

path, kind = Path(sys.argv[1]), sys.argv[2]
if kind not in ("spin", "rwlock"):
    sys.exit(f"rivals.py: no design is named {kind}")
raw = path.read_bytes().decode("utf-8")
t = raw.replace("\r\n", "\n")


def put(old, new):
    """Changes the source in one place, or ends the program: a design half applied would be measured under a name it does not
    deserve.
    old   the text to replace, whole lines of cookies.asm as they are today; it must be there exactly once
    new   what stands there in the rival
    Returns nothing: the changed source is in t. Raises SystemExit, with the text, when it is gone or there more than once."""
    global t
    if t.count(old) != 1:
        sys.exit(f"rivals.py: found {t.count(old)} times, not once:\n{old}")
    t = t.replace(old, new)


# A reader takes the lock at once, not after its tries without one.
put("""    mov     dword [rsp + WR_TRIES], CK_TRIES
.try:
""", """    mov     dword [rsp + WR_TRIES], 0
    jmp     .at_once
.try:
""")
put("""    pause
    dec     dword [rsp + WR_TRIES]
    jns     .try
    call    ck_lock
""", """    pause
.at_once:
    dec     dword [rsp + WR_TRIES]
    jns     .try
    %s
""" % ("call    ck_lock" if kind == "spin" else "CK_SHARE rbx"))
if kind == "rwlock":
    # The C library's functions keep no register that a caller of ck_lock counts on, and want an aligned stack: hence the pushes.
    put("""    .free:          resq CK_CLASSES
endstruc
""", """    .free:          resq CK_CLASSES
    .rw:            resb 64                 ; pthread_rwlock_t (56 octets): zeros are PTHREAD_RWLOCK_INITIALIZER
endstruc
extern pthread_rwlock_rdlock
extern pthread_rwlock_wrlock
extern pthread_rwlock_unlock
%macro CK_RW 2
    push    rax
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    r8
    push    r9
    push    r10
    push    r11
    push    r12
    mov     r12, rsp
    and     rsp, -16
    lea     rdi, [%1 + ck.rw]
    call    %2 wrt ..plt
    mov     rsp, r12
    pop     r12
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rax
%endmacro
%macro CK_SHARE 1
    CK_RW %1, pthread_rwlock_rdlock
%endmacro
""")
    put("""ck_lock:
    lock bts dword [rbx + ck.lock], 0
    jc      .wait
    ret
""", """ck_lock:
    CK_RW rbx, pthread_rwlock_wrlock
    ret
""")
    put("""%macro CK_UNLOCK 1
    mov     dword [%1 + ck.lock], 0         ; (a plain store: others only ever set the bit, which is set)
%endmacro
""", """%macro CK_UNLOCK 1
    CK_RW %1, pthread_rwlock_unlock
%endmacro
""")
path.write_bytes(t.replace("\n", "\r\n" if "\r\n" in raw else "\n").encode("utf-8"))
print(f"rivals.py: {path} is the design {kind} now")
