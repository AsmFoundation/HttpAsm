"""mutants.py SPEC count|tests|native|env|apply K TREE|restore K TREE - the mutation runner's hands on one copy of the sources; the originals
are read from $MUT_SRC. (vm-mutants.sh says what a SPEC holds.)"""
import os
import runpy
import shutil
import sys
from pathlib import Path

spec = runpy.run_path(sys.argv[1])
M = spec["MUTANTS"]
what = sys.argv[2]
SRC = Path(os.environ["MUT_SRC"])
if what == "count":
    print(len(M))
elif what == "tests":
    print("\n".join(spec["TESTS"]))
elif what == "native":
    print("\n".join(spec.get("NATIVE", [])))
elif what == "env":
    print("\n".join(["MUTANTS=1"] + [f"{k}={v}" for k, v in spec.get("ENV", {}).items()]))
else:
    name, rel, old, new = M[int(sys.argv[3])]
    path = Path(sys.argv[4]) / rel
    if what == "restore":
        shutil.copyfile(SRC / rel, path)
    else:
        print(name)
        raw = (SRC / rel).read_bytes().decode("utf-8")
        nl = "\r\n" if "\r\n" in raw else "\n"
        t = raw.replace("\r\n", "\n")
        if t.count(old) != 1:
            sys.exit(f"   found {t.count(old)} times: {old[:90]!r}")
        path.write_bytes(t.replace(old, new).replace("\n", nl).encode("utf-8"))
