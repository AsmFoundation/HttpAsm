# =============================================================================
# codecs.sh - what the certificate compression fuzzers (tests/fuzz/zlib.c, brotli.c, zstd.c: M2
# step 4g) and the content codings' (coding_deflate.c, coding_brotli.c, coding_zstd.c: M5's client,
# C5) compile of their references, sourced by tests/fuzz/one.sh (libFuzzer builds) and
# tests/fuzz/replay.sh (the replays, and the coverage gate through them), so both build the same
# code. tests/tools.sh pins the release archives.
#   zlib 1.3.1: the library without its gz* file functions.
#   Brotli 1.1.0: common, decoder and encoder; its headers in c/include.
#   zstd 1.5.7: common, compressor and decompressor; its x86-64 Huffman assembly left out
#   (ZSTD_DISABLE_ASM: C, which the sanitizers see), no legacy formats (ZSTD_LEGACY_SUPPORT=0:
#   the RFC's frames only), its xxHash named ZSTD_XXH* as its own Makefile names it; and without its
#   fast Huffman loops (HUF_DISABLE_FAST_DECODE): they take literals whose bitstream has bits left,
#   which RFC 8878 4.2.2 calls faulty and its other loops refuse, as HttpAsm does.
# Each archive unpacks with one top directory (stripped); a source is a path in it without .c.
# =============================================================================
# shellcheck disable=SC2034
codec_zlib_archive=zlib-1.3.1.tar.gz
codec_zlib_dir=zlib-1.3.1
codec_zlib_include=.
codec_zlib_flags=""
codec_zlib_sources=(adler32 compress crc32 deflate inffast inflate inftrees trees uncompr zutil)

codec_brotli_archive=brotli-1.1.0.tar.gz
codec_brotli_dir=brotli-1.1.0
codec_brotli_include=c/include
codec_brotli_flags=""
codec_brotli_sources=(c/common/constants c/common/context c/common/dictionary c/common/platform
  c/common/shared_dictionary c/common/transform c/dec/bit_reader c/dec/decode c/dec/huffman c/dec/state
  c/enc/backward_references c/enc/backward_references_hq c/enc/bit_cost c/enc/block_splitter c/enc/brotli_bit_stream
  c/enc/cluster c/enc/command c/enc/compound_dictionary c/enc/compress_fragment c/enc/compress_fragment_two_pass
  c/enc/dictionary_hash c/enc/encode c/enc/encoder_dict c/enc/entropy_encode c/enc/fast_log c/enc/histogram
  c/enc/literal_cost c/enc/memory c/enc/metablock c/enc/static_dict c/enc/utf8_util)

codec_zstd_archive=zstd-1.5.7.tar.gz
codec_zstd_dir=zstd-1.5.7
codec_zstd_include=lib
codec_zstd_flags="-DZSTD_DISABLE_ASM -DZSTD_LEGACY_SUPPORT=0 -DXXH_NAMESPACE=ZSTD_ -DHUF_DISABLE_FAST_DECODE"
codec_zstd_sources=(lib/common/debug lib/common/entropy_common lib/common/error_private lib/common/fse_decompress
  lib/common/pool lib/common/threading lib/common/xxhash lib/common/zstd_common lib/compress/fse_compress
  lib/compress/hist lib/compress/huf_compress lib/compress/zstd_compress lib/compress/zstd_compress_literals
  lib/compress/zstd_preSplit
  lib/compress/zstd_compress_sequences lib/compress/zstd_compress_superblock lib/compress/zstd_double_fast
  lib/compress/zstd_fast lib/compress/zstd_lazy lib/compress/zstd_ldm lib/compress/zstd_opt
  lib/compress/zstdmt_compress lib/decompress/huf_decompress lib/decompress/zstd_ddict lib/decompress/zstd_decompress
  lib/decompress/zstd_decompress_block)

# codec_objects CODEC REFS COMPILER FLAGS...: the codec's archive (tests/.tools/) unpacked once
# into REFS/DIR/src, each of its sources compiled once into REFS/DIR/obj by COMPILER with FLAGS,
# the codec's own flags and its include directory; prints the objects. TOOLS must name
# tests/.tools.
codec_objects() {
  local codec="$1" refs="$2" cc="$3" archive dir include flags src obj
  shift 3
  archive="codec_${codec}_archive"
  dir="codec_${codec}_dir"
  include="codec_${codec}_include"
  flags="codec_${codec}_flags"
  local -n sources="codec_${codec}_sources"
  dir="$refs/${!dir}"
  if [ ! -d "$dir/src" ]; then
    mkdir -p "$dir/src"
    tar -xzf "$TOOLS/${!archive}" -C "$dir/src" --strip-components=1
  fi
  mkdir -p "$dir/obj"
  for src in "${sources[@]}"; do
    obj="$dir/obj/$(printf '%s' "$src" | tr / _).o"
    if [ ! -f "$obj" ]; then
      # shellcheck disable=SC2086
      "$cc" "$@" ${!flags} -I "$dir/src/${!include}" -c "$dir/src/$src.c" -o "$obj" >&2
    fi
    printf '%s\n' "$obj"
  done
}

# codec_of FUZZER: the codec whose reference a fuzzer of either family is held to.
codec_of() {
  case "$1" in
    coding_deflate) printf zlib ;;
    coding_*) printf '%s' "${1#coding_}" ;;
    *) printf '%s' "$1" ;;
  esac
}

# codec_include CODEC REFS: the include directory the fuzzer's source needs.
codec_include() {
  local dir="codec_${1}_dir" include="codec_${1}_include"
  printf '%s' "$2/${!dir}/src/${!include}"
}
