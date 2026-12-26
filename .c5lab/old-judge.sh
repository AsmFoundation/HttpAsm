#!/bin/bash
# old-judge.sh - the kept inputs of coding_zstd under its judge as it is and as it was (old.coding_zstd.c, in this folder): the one must pass them all, the other must stop at the new ones.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dotnet build src/HttpAsm/HttpAsm.asmproj -c Release -v q --nologo 2>&1 | tail -3
bash tests/tools.sh > .c5tools.txt 2>&1 || { tail -5 .c5tools.txt; exit 3; }
bash tests/fuzz/replay.sh Release "$PWD/.c5run/new" coding_zstd > .c5new.txt 2>&1; new=$?
tail -3 .c5new.txt | cut -c1-300
cp "$here/old.coding_zstd.c" tests/fuzz/coding_zstd.c
bash tests/fuzz/replay.sh Release "$PWD/.c5run/old" coding_zstd > .c5old.txt 2>&1; echo "the old judge, every input: $?"
tail -3 .c5old.txt | cut -c1-300
stopped=0
for f in tests/fuzz/seeds/coding_zstd/*block-past-the-window*; do
  for which in new old; do
    .c5run/$which/replay-coding_zstd "$f" > .c5one.txt 2>&1; code=$?
    echo "$which $(basename "$f"): $code $(grep -a -m1 '^fuzz: \|coding' .c5one.txt | cut -c1-200)"
    [ $which = old ] && [ $code -ne 0 ] && stopped=$((stopped + 1))
  done
done
echo "the new judge: $new; the old one stopped at $stopped of the new inputs"
[ $new = 0 ] && [ $stopped -gt 0 ]
