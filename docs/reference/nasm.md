# NASM

An assembly program calls `libhttpasm.so` through the same C ABI as a C program, with the System V calling convention.
`httpasm.inc` gives it the declarations: the functions as `extern`s, and - through `httpasm_abi.inc`, which it includes -
every structure as a `struc` with the same offsets as `httpasm.h`, and every flag, id and constant as an `equ`.

```nasm
%include "httpasm.inc"

        call    httpasm_abi_version wrt ..plt   ; eax = 0 until the first release
```

The structures' sizes are checked at run time by the tests, which hold every `struc` to `httpasm_struct_size`.

## Functions without an extern

`httpasm.h` declares 470 functions; `httpasm.inc` has an `extern` for 438 of them.
The other 32 are called the same way once the program declares them itself (`extern httpasm_zlib_decompress`):

`httpasm_adler32` · `httpasm_brotli_compress` · `httpasm_brotli_compress_bound` · `httpasm_brotli_decompress` · `httpasm_crl_record_find` · `httpasm_crl_store_add_pem` · `httpasm_crl_store_next` · `httpasm_crl_store_query` · `httpasm_hpke_derive_key_pair` · `httpasm_hpke_export` · `httpasm_hpke_open` · `httpasm_hpke_public_key` · `httpasm_hpke_seal` · `httpasm_hpke_setup_receiver` · `httpasm_hpke_setup_sender` · `httpasm_hpke_wipe` · `httpasm_pem_certificates` · `httpasm_tls13_alpn` · `httpasm_tls13_compression` · `httpasm_tls13_ech` · `httpasm_tls13_exporter` · `httpasm_tls13_peer_delegated` · `httpasm_tls13_server_name` · `httpasm_tls_delegated_credential_make` · `httpasm_tls_ech_config_make` · `httpasm_xxh64` · `httpasm_zlib_compress` · `httpasm_zlib_compress_bound` · `httpasm_zlib_decompress` · `httpasm_zstd_compress` · `httpasm_zstd_compress_bound` · `httpasm_zstd_decompress`
