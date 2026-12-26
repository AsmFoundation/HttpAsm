#!/usr/bin/env python3
"""controls.py LIST.py CLASS,CLASS... I/N - mutants of the handler's C# on a runner of GitHub's, once the classes were built (test.sh, BUILD_ONLY=1): every N-th of LIST's MUTANTS from the I-th on is written in place, the
handler alone built, the classes run on it until the first failure, and the file put back. LIST.py defines MUTANTS: (name, path, old text, new text), and at will a fifth, the classes that judge this one alone; CLASSES ("-" on the command line means these), FIRST, PERTURB.
Status 1 where one survived or was not judged."""
import io
import os
import re
import shutil
import subprocess
import sys
import time

names = {"__file__": sys.argv[1], "__name__": "listing"}
exec(compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec"), names)
MUTANTS = names["MUTANTS"]
CLASSES = names.get("CLASSES") if sys.argv[2] == "-" else sys.argv[2].split(",")
FIRST = names.get("FIRST") if isinstance(names.get("FIRST"), dict) else {}          # (a file: the classes that are asked first about it; the others only where these let the mutant through)
first, step = (int(x) for x in sys.argv[3].split("/"))
OUT = "tests/HttpAsm.Tests/bin/Release/net10.0"
DLL = "HttpAsm.Net.Http.dll"
BUILT = "src/HttpAsm.Net.Http/bin/Release/net10.0/" + DLL
BUILD = ["dotnet", "build", "src/HttpAsm.Net.Http/HttpAsm.Net.Http.csproj", "-c", "Release", "-v", "q", "--nologo", "--no-restore", "-p:BuildProjectReferences=false",
         "-p:RunAnalyzers=false", "-p:TreatWarningsAsErrors=false", "-m:1", "-clp:NoSummary"]


def run(timeout, classes):
    """The classes (or methods, "Class.Method"), in one process, stopped at the first failure.

    Args:
        timeout: Seconds, after which it counts as hung.
        classes: Their names, without the namespace.

    Returns:
        Whether a test failed, and what is to be told of it.
    """
    args = ["dotnet", "HttpAsm.Tests.dll", "-stopOnFail"]
    for c in classes:
        args += ["-method" if "." in c else "-class", "HttpAsm.Tests." + c]
    # (a list says PERTURB = False where memory tests look for what a free leaves behind: the setting writes over it)
    env = dict(os.environ, DOTNET_DbgEnableMiniDump="0", **({"MALLOC_PERTURB_": "165"} if names.get("PERTURB", True) else {}))
    try:
        p = subprocess.run(args, cwd=OUT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return True, "it hung"
    text = re.sub(r"\x1b\[[0-9;]*m", "", p.stdout.decode("utf-8", "replace"))
    if p.returncode == 0 and "Failed: 0" in text:
        return False, re.findall(r"Total: \d+", text)[-1]
    failed = re.findall(r"HttpAsm\.Tests\.(\S+?)((?:\(.*)?) \[FAIL\]\s*\n((?:.*\n){0,8})", text)
    # (what it said, too: a mutant caught by a test that has nothing to do with it is no mutant caught)
    return True, f"{failed[0][0]}{failed[0][1][:90]} said: " + " ".join(failed[0][2].split())[:200] if failed else "the process ended: " + str(p.returncode) + " " + text[-200:].replace("\n", " ")


def main():
    """Judges this slice's mutants."""
    subprocess.run(BUILD, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    shutil.copy(BUILT, OUT + "/" + DLL)
    start = time.time()
    caught, by = run(900, CLASSES)
    if caught:
        print("unmutated: failed once: " + by, flush=True)
        caught, by = run(900, CLASSES)
    print("unmutated:", "FAILS, nothing can be judged: " + by if caught else by, f"{time.time() - start:.0f} s", flush=True)
    if caught:
        sys.exit(3)
    chosen = [(k, m) for k, m in enumerate(MUTANTS) if k % step == first]
    left, unjudged = [], 0
    for k, m in chosen:
        name, path, old, new = m[:4]
        judges = m[4] if len(m) > 4 and m[4] else CLASSES
        text = io.open(path, encoding="utf-8", newline="").read()
        nl = "\r\n" if "\r\n" in text else "\n"
        o, n = old.replace("\n", nl), new.replace("\n", nl)
        if text.count(o) != 1:
            unjudged += 1
            print(f"{k:03d} NO SUCH TEXT ({text.count(o)}): {name}", flush=True)
            continue
        try:
            io.open(path, "w", encoding="utf-8", newline="").write(text.replace(o, n))
            b = subprocess.run(BUILD, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if b.returncode != 0:
                unjudged += 1
                print(f"{k:03d} DOES NOT BUILD: {name}: " + (re.findall(r"error [^\n]*", b.stdout.decode("utf-8", "replace")) or ["?"])[0][:200], flush=True)
                continue
            shutil.copy(BUILT, OUT + "/" + DLL)
            start = time.time()
            first_asked = [] if len(m) > 4 and m[4] else [c for c in FIRST.get(path, []) if c in CLASSES]
            caught, by = run(420, first_asked or judges)
            if not caught and first_asked and [c for c in CLASSES if c not in first_asked]:
                caught, by = run(600, [c for c in CLASSES if c not in first_asked])
            print(f"{k:03d} {'caught' if caught else 'SURVIVED'}: {name}: {by} ({time.time() - start:.0f} s)", flush=True)
            if not caught:
                left.append(name)
        finally:
            io.open(path, "w", encoding="utf-8", newline="").write(text)
    print(f"== {len(chosen)} of {len(MUTANTS)} mutants: {len(chosen) - len(left) - unjudged} caught, {len(left)} survived, {unjudged} were not judged", flush=True)
    for name in left:
        print("SURVIVOR:", name, flush=True)
    sys.exit(1 if left or unjudged else 0)


main()
