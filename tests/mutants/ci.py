"""ci.py - temporary, on one of GitHub's machines: puts one fault at a time into a part of HttpAsm, builds that part, and says which test finds it. Never on main.

Usage: ci.py PART LIST SHARD SHARDS [WORD ...]
  PART    kestrel (the ASP.NET Core server's C#), native (libhttpasm.so's own assembly), leaks (the same, judged by what is never freed and by glibc's strict allocator as well)
          or assembly (as native, with the core's: files below src/)
  LIST    a file of faults, a Python literal: [(name, file, old, new), ...], the files below the part's own folder
  SHARD   this machine's number, from 0, of SHARDS: it takes every SHARDS-th fault of the list
  WORD    only the faults whose name has one of the words
Environment: METHODS the tests that have to find each (Class.Method, with a * at the end for many): the run ends with the first that fails
             LIMIT   the seconds that the tests may take
The checkout is changed in place: the machine is thrown away behind it.
What failed is run once more by itself, and where it passes then all of it is: a busy machine finds faults that are not there.
"""
import ast
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

WORK = pathlib.Path(__file__).resolve().parents[2]
OUTPUT = WORK / "tests/HttpAsm.Tests/bin/Release/net10.0"
# A part: its folder, its project, what the build makes, where the tests have that, and whether the project is built by itself.
PARTS = {
    "kestrel": ("src/HttpAsm.AspNetCore.Kestrel", "HttpAsm.AspNetCore.Kestrel.csproj", "bin/Release/net10.0/HttpAsm.AspNetCore.Kestrel.dll", ".", True),
    "native": ("src/HttpAsm", "HttpAsm.asmproj", "bin/Release/libc/linux-x64/libhttpasm.so", "runtimes/linux-x64/native", True),
    "leaks": ("src/HttpAsm", "HttpAsm.asmproj", "bin/Release/libc/linux-x64/libhttpasm.so", "runtimes/linux-x64/native", True),
    "assembly": ("src", "HttpAsm/HttpAsm.asmproj", "HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so", "runtimes/linux-x64/native", False),
}
FOLDER, PROJECT, MADE, PLACE, ALONE = PARTS[sys.argv[1]]
METHODS = os.environ["METHODS"].split()
LIMIT = int(os.environ.get("LIMIT", "600"))


def run(command, timeout=600, more=None):
    """Runs a command in the checkout.

    Args:
        command: Its words.
        timeout: How long it may take, in seconds.
        more: What its environment has beside this process' own.

    Returns:
        Its exit code and all that it said; a code of -1 where it took too long.
    """
    try:
        done = subprocess.run(command, cwd=WORK, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=timeout, env=os.environ | (more or {}))
        return done.returncode, done.stdout
    except subprocess.TimeoutExpired as late:
        return -1, late.stdout.decode(errors="replace") if isinstance(late.stdout, bytes) else (late.stdout or "")


def build():
    """Builds the part's project alone and puts what it makes beside the tests.

    Returns:
        The errors, or an empty text. A build that made nothing new counts as an error: the tests would run over the unchanged part.
    """
    made = WORK / FOLDER / MADE
    before = made.stat().st_mtime_ns if made.exists() else 0
    code, said = run(["dotnet", "build", f"{FOLDER}/{PROJECT}", "-c", "Release", "--no-restore", *(["--no-dependencies"] if ALONE else []), "-nodeReuse:false", "-p:UseSharedCompilation=false"])
    if code != 0:
        return "\n".join(sorted({line.strip() for line in said.splitlines() if "error" in line})[:3]) or said[-400:]
    if made.stat().st_mtime_ns == before and build.done:
        return "the build made nothing new"
    build.done = True
    shutil.copy2(made, OUTPUT / PLACE)
    return ""


build.done = False


def tests(methods):
    """Runs tests, as far as the first that fails.

    Args:
        methods: Their names below HttpAsm.Tests, a * at the end for many.

    Returns:
        The names of those that failed; "(hangs)" or "(no total)" where the run did not end as one does.
    """
    follows = sys.argv[1] == "leaks"
    words = ["dotnet", str(OUTPUT / "HttpAsm.Tests.dll"), *([] if follows else ["-stopOnFail"])]
    for name in methods:
        words += ["-method", f"HttpAsm.Tests.{name}"]
    strict = {"MALLOC_CHECK_": "3", "MALLOC_PERTURB_": "165", "HTTPASM_LEAKS_OVER": "/usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0"} if follows else {}
    code, said = run((["bash", "tests/native/leaks.sh"] if follows else []) + words, timeout=LIMIT, more=strict)
    said = re.sub(r"\x1b\[[0-9;]*m", "", said)
    failed = [match.group(1) for match in re.finditer(r"^\s*HttpAsm\.Tests\.(\S.*) \[FAIL\]", said, re.M)]
    failed += [f"(left: {line[10:160]})" for line in said.splitlines() if line.startswith("leaks.sh: ") and "never freed" in line][:3]
    if code == -1:
        failed.append("(hangs)")
    elif "Total:" not in said:
        last = [line for line in said.strip().splitlines() if line.strip()][-1:] or [""]
        failed.append(f"(no total: {code} {last[0][:160]})")
    return failed


def judged():
    """Runs METHODS, and what failed once more.

    Returns:
        A word (found, SURVIVED or doubtful) and the names of the tests that failed.
    """
    failed = tests(METHODS)
    if not failed:
        return "SURVIVED", failed
    if any(name.startswith("(") for name in failed):
        return "found", failed
    if tests(sorted({name.split("(")[0] for name in failed})):
        return "found", failed
    again = tests(METHODS)
    return ("found", again) if again else ("doubtful", failed)


def main():
    """Tries this machine's faults, and says what became of each."""
    faults = ast.literal_eval((WORK / sys.argv[2]).read_text(encoding="utf-8"))
    words = sys.argv[5:]
    faults = [one for one in faults if not words or any(word in one[0] for word in words)][int(sys.argv[3])::int(sys.argv[4])]
    errors, begun = build(), time.monotonic()
    word, failed = judged() if not errors else ("", [])
    print(f"unchanged: {errors or 'built'}; {word} {failed[:3]}; {time.monotonic() - begun:.0f} s", flush=True)
    if errors or word == "found":
        sys.exit(1)
    left = []
    for name, file, old, new in faults:
        path = WORK / FOLDER / file
        original = path.read_bytes()
        text = original.decode("utf-8").replace("\r\n", "\n")
        if text.count(old) != 1:
            print(f"??       {name}: the text is there {text.count(old)} times", flush=True)
            left.append(name + " (not tried)")
            continue
        path.write_text(text.replace(old, new), encoding="utf-8")
        errors, begun = build(), time.monotonic()
        if errors:
            print(f"no build {name}: {errors[:400]}", flush=True)
            left.append(name + " (does not build)")
        else:
            word, failed = judged()
            print(f"{word:8} {name}: {len(failed)} {[one[:130] for one in failed[:2]]} {time.monotonic() - begun:.0f} s", flush=True)
            if word != "found":
                left.append(name)
        path.write_bytes(original)
        os.utime(path)                                      # (or a build that goes by times would take the next one for built)
    print(f"{len(faults)} tried, {len(left)} left: {left}")


main()
