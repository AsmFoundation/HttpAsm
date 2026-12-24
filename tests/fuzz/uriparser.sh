# =============================================================================
# uriparser.sh - what tests/fuzz/redirect.c (M5's client, C5) compares its resolving with: uriparser 1.0.3's parser, resolver
# and writer (BSD-3-Clause), sourced by tests/fuzz/one.sh (libFuzzer builds) and tests/fuzz/replay.sh (the replays), so both
# build the same code. tests/tools.sh pins the release archive.
# =============================================================================

# uriparser_objects TOOLS REFS COMPILER FLAGS...: the archive in TOOLS (tests/.tools) unpacked once into REFS/uriparser-1.0.3, the sources
# compiled once by COMPILER with FLAGS; prints the objects. Its char functions alone (URI_NO_UNICODE). UriConfig.h is what its CMake
# writes, here empty: it would say whether reallocarray is there, and uriparser has its own without.
uriparser_objects() {
  local tools="$1" dir="$2/uriparser-1.0.3" cc="$3" src
  shift 3
  if [ ! -d "$dir/src" ]; then
    mkdir -p "$dir"
    tar -xzf "$tools/uriparser-1.0.3.tar.gz" -C "$dir" --strip-components=1
    : > "$dir/src/UriConfig.h"
  fi
  mkdir -p "$dir/obj"
  for src in UriCommon UriIp4 UriIp4Base UriMemory UriParse UriParseBase UriRecompose UriResolve; do
    if [ ! -f "$dir/obj/$src.o" ]; then
      "$cc" "$@" -DURI_NO_UNICODE -DURI_STATIC_BUILD -I "$dir/include" -c "$dir/src/$src.c" -o "$dir/obj/$src.o" >&2
    fi
    printf '%s\n' "$dir/obj/$src.o"
  done
}
