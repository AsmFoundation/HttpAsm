; =============================================================================
; abi.asm - the parts of libhttpasm.so's C ABI (include/httpasm.h) that belong to the library
; rather than to the core: its version, and the sizes of its structures.
; =============================================================================
default rel
%include "httpasm.inc"

section .text

; -----------------------------------------------------------------------------
; uint32_t httpasm_abi_version(void)
;   The ABI version of this library, HTTPASM_ABI_VERSION: 0 until the first release. A caller
;   compiled against another version must not use the library.
;   Out: eax. Clobbers nothing else.
; -----------------------------------------------------------------------------
global httpasm_abi_version:function (httpasm_abi_version.end - httpasm_abi_version)
align 16
httpasm_abi_version:
    mov     eax, HTTPASM_ABI_VERSION
    ret
.end:

; -----------------------------------------------------------------------------
; const char *httpasm_version(void)
;   The library's version as its package has it, "0.1.0-prerelease2", closed by a zero: for a log, a report of a fault, a --version. Before the word itself stands
;   "HttpAsm ", so that "strings libhttpasm.so | grep '^HttpAsm [0-9]'" tells which one a file is without loading it.
;   Out: rax. Clobbers nothing else.
; -----------------------------------------------------------------------------
%ifndef HTTPASM_VERSION
  %error "HTTPASM_VERSION is not defined: HttpAsm.asmproj hands it over"
%endif
%defstr HA_VERSION HTTPASM_VERSION

global httpasm_version:function (httpasm_version.end - httpasm_version)
align 16
httpasm_version:
    lea     rax, [rel s_version]
    ret
.end:

section .rodata
    db      "HttpAsm "
s_version:
    db      HA_VERSION, 0
section .text

; -----------------------------------------------------------------------------
; uint32_t httpasm_struct_size(uint32_t which)
;   The size the library uses for one of its structures, so a binding (the .NET tests' copies,
;   a C program's header) can check its layout matches: 1 httpasm_field, 2 httpasm_request,
;   3 httpasm_h1_limits, 4 httpasm_response, 5 httpasm_response_head, 6 httpasm_h1_chunked,
;   7 httpasm_server_options, 8 httpasm_hpack_output, 9 httpasm_client_response,
;   10 httpasm_sha256_ctx, 11 httpasm_hmac_sha256_ctx, 12 httpasm_sha512_ctx,
;   13 httpasm_hmac_sha384_ctx, 14 httpasm_aes_key, 15 httpasm_aes_gcm_key,
;   16 httpasm_rsa_public_key, 17 httpasm_rsa_private_key, 18 httpasm_rsa_private_numbers,
;   19 httpasm_ed25519_private_key, 20 httpasm_sha3_ctx, 21 httpasm_ed448_private_key,
;   22 httpasm_hmac_sha512_ctx, 23 httpasm_asn1, 24 httpasm_pem, 25 httpasm_private_key,
;   26 httpasm_certificate, 27 httpasm_public_key, 28 httpasm_tls13_record_key,
;   29 httpasm_tls_extensions, 30 httpasm_tls13_hello, 31 httpasm_tls13_server_config,
;   32 httpasm_tls13_event, 33 httpasm_tls13_connection, 34 httpasm_tls13_client_config,
;   35 httpasm_tls13_ticket_keys, 36 httpasm_tls13_ticket_state, 37 httpasm_tls13_replay (its
;   header: the slots follow), 38 httpasm_tls13_client_options, 39 httpasm_tls_delegation (4f3),
;   40 httpasm_hpke_params, 41 httpasm_hpke_context (4f4), 42 httpasm_tls_ech_key,
;   43 httpasm_tls_ech_config_params (4f5), 44 httpasm_sha1_ctx, 45 httpasm_hmac_sha1_ctx
;   (M3 step 2), 46 httpasm_der (M3 step 3), 47 httpasm_x509_extensions, 48 httpasm_general_name,
;   49 httpasm_policy_information, 50 httpasm_policy_mapping, 51 httpasm_distribution_point,
;   52 httpasm_access_description (M3 step 4b), 53 httpasm_crl, 54 httpasm_crl_entry,
;   55 httpasm_crl_cursor, 56 httpasm_x509_crl_extensions (M3 step 4c), 57 httpasm_pkcs12
;   (M3 step 5), 58 httpasm_trust_anchor, 59 httpasm_trust_store, 60 httpasm_trust_query (M3
;   step 6b), 61 httpasm_path_options, 62 httpasm_path_policy, 63 httpasm_path_result (M3 step
;   6c), 64 httpasm_chain_result (M3 step 6d), 65 httpasm_crl_record, 66 httpasm_crl_store,
;   67 httpasm_crl_query, 68 httpasm_revocation (M3 step 7a), 69 httpasm_ocsp_response,
;   70 httpasm_ocsp_single, 71 httpasm_ocsp_cursor (7b), 72 httpasm_url, 73 httpasm_fetch_options,
;   74 httpasm_fetch_result, 75 httpasm_online_options, 76 httpasm_online_stats (7d),
;   77 httpasm_sct, 78 httpasm_sct_cursor, 79 httpasm_ct_log, 80 httpasm_ct_input,
;   81 httpasm_ct_policy, 82 httpasm_ct_result (M3 step 8a), 83 httpasm_quic_key (M4 step 2),
;   84 httpasm_quic_frame, 85 httpasm_quic_params, 86 httpasm_quic_header_view (M4 step 4a),
;   87 httpasm_address, 88 httpasm_quic_path, 89 httpasm_quic_config, 90 httpasm_quic_event,
;   91 httpasm_quic_burst, 92 httpasm_quic_connection (opaque: HTTPASM_QUIC_CONNECTION_SIZE, which
;   the core checks against its layout) (M4 step 4a-2), 93 httpasm_h3_event, 94 httpasm_h3_setting,
;   95 httpasm_h3_reader (opaque: HTTPASM_H3_READER_SIZE, checked the same way) (M4 step 7b),
;   96 httpasm_quic_seal_item (M4 step 10), 97 httpasm_xdp_frame_view (M4 step 11), 98 httpasm_xdp_stats (11b);
;   99 httpasm_upstream_member, 100 httpasm_upstream_options (phase G); 101 httpasm_proxy_route,
;   102 httpasm_access_rule, 103 httpasm_proxy_options (phase G2) - phase G numbered them 44 to 48 on its own
;   branch, merged into M5's on 2026-12-12 after M3 and M4 had taken 44 to 98; 104 httpasm_upstream_piece (M5's
;   client, C2: an upload's piece); 105 httpasm_alt_svc (C4c); 106 httpasm_decoder_io, 110 httpasm_redirect,
;   111 httpasm_cookie_request, 112 httpasm_cookie, 113 httpasm_cookies_options (C5); 114 httpasm_md5_ctx, 115 httpasm_challenge, 116
;   httpasm_auth_param, 117 httpasm_digest_request (C5: HTTP authentication); 118 httpasm_upstream_proxy, 119 httpasm_socks (C5: proxies); 122 httpasm_h2_limits, 123 httpasm_server_times (2027-01-01); 0 for
;   anything else.
;   In: edi. Out: eax. Clobbers rcx and the flags.
; -----------------------------------------------------------------------------
section .rodata
align 4
struct_sizes:
    dd 0
    dd httpasm_field_size
    dd httpasm_request_size
    dd httpasm_h1_limits_size
    dd httpasm_response_size
    dd httpasm_response_head_size
    dd httpasm_h1_chunked_size
    dd httpasm_server_options_size
    dd httpasm_hpack_output_size
    dd httpasm_client_response_size
    dd httpasm_sha256_ctx_size
    dd httpasm_hmac_sha256_ctx_size
    dd httpasm_sha512_ctx_size
    dd httpasm_hmac_sha384_ctx_size
    dd httpasm_aes_key_size
    dd httpasm_aes_gcm_key_size
    dd httpasm_rsa_public_key_size
    dd httpasm_rsa_private_key_size
    dd httpasm_rsa_private_numbers_size
    dd httpasm_ed25519_private_key_size
    dd httpasm_sha3_ctx_size
    dd httpasm_ed448_private_key_size
    dd httpasm_hmac_sha512_ctx_size
    dd httpasm_asn1_size
    dd httpasm_pem_size
    dd httpasm_private_key_size
    dd httpasm_certificate_size
    dd httpasm_public_key_size
    dd httpasm_tls13_record_key_size
    dd httpasm_tls_extensions_size
    dd httpasm_tls13_hello_size
    dd httpasm_tls13_server_config_size
    dd httpasm_tls13_event_size
    dd httpasm_tls13_connection_size
    dd httpasm_tls13_client_config_size
    dd httpasm_tls13_ticket_keys_size
    dd httpasm_tls13_ticket_state_size
    dd httpasm_tls13_replay_size
    dd httpasm_tls13_client_options_size
    dd httpasm_tls_delegation_size
    dd httpasm_hpke_params_size
    dd httpasm_hpke_context_size
    dd httpasm_tls_ech_key_size
    dd httpasm_tls_ech_config_params_size
    dd httpasm_sha1_ctx_size
    dd httpasm_hmac_sha1_ctx_size
    dd httpasm_der_size
    dd httpasm_x509_extensions_size
    dd httpasm_general_name_size
    dd httpasm_policy_information_size
    dd httpasm_policy_mapping_size
    dd httpasm_distribution_point_size
    dd httpasm_access_description_size
    dd httpasm_crl_size
    dd httpasm_crl_entry_size
    dd httpasm_crl_cursor_size
    dd httpasm_x509_crl_extensions_size
    dd httpasm_pkcs12_size
    dd httpasm_trust_anchor_size
    dd httpasm_trust_store_size
    dd httpasm_trust_query_size
    dd httpasm_path_options_size                    ; 61-63: path validation (M3 step 6c)
    dd httpasm_path_policy_size
    dd httpasm_path_result_size
    dd httpasm_chain_result_size                    ; 64: path building (M3 step 6d)
    dd httpasm_crl_record_size                      ; 65-68: CRL stores, revocation (M3 step 7a)
    dd httpasm_crl_store_size
    dd httpasm_crl_query_size
    dd httpasm_revocation_size
    dd httpasm_ocsp_response_size                  ; 69-71: OCSP (M3 step 7b)
    dd httpasm_ocsp_single_size
    dd httpasm_ocsp_cursor_size
    dd httpasm_url_size                             ; 72-74: fetching (M3 step 7d)
    dd httpasm_fetch_options_size
    dd httpasm_fetch_result_size
    dd httpasm_online_options_size                  ; 75-76: online verification (M3 step 7d)
    dd httpasm_online_stats_size
    dd httpasm_sct_size                             ; 77-82: Certificate Transparency (M3 step 8a)
    dd httpasm_sct_cursor_size
    dd httpasm_ct_log_size
    dd httpasm_ct_input_size
    dd httpasm_ct_policy_size
    dd httpasm_ct_result_size
    dd httpasm_quic_key_size                        ; 83: QUIC's packet protection (M4 step 2)
    dd httpasm_quic_frame_size                      ; 84-86: QUIC's codecs (M4 step 4a)
    dd httpasm_quic_params_size
    dd httpasm_quic_header_view_size
    dd httpasm_address_size                    ; 87-92: the QUIC connection (M4 step 4a-2)
    dd httpasm_quic_path_size
    dd httpasm_quic_config_size
    dd httpasm_quic_event_size
    dd httpasm_quic_burst_size
    dd HTTPASM_QUIC_CONNECTION_SIZE
    dd httpasm_h3_event_size                        ; 93-95: HTTP/3's frames (M4 step 7b)
    dd httpasm_h3_setting_size
    dd HTTPASM_H3_READER_SIZE
    dd httpasm_quic_seal_item_size                  ; 96: a burst's packets sealed in one call (M4 step 10)
    dd httpasm_xdp_frame_view_size                  ; 97: an AF_XDP frame as read (M4 step 11)
    dd httpasm_xdp_stats_size                       ; 98: AF_XDP's counts (M4 step 11b)
    dd httpasm_upstream_member_size                 ; 99-100: upstreams (phase G: upstream.asm)
    dd httpasm_upstream_options_size
    dd httpasm_proxy_route_size                     ; 101-103: the proxy module (phase G2: proxy.asm)
    dd httpasm_access_rule_size
    dd httpasm_proxy_options_size
    dd httpasm_upstream_piece_size                  ; 104: an upload's piece (M5's client, C2: upstream.asm)
    dd httpasm_alt_svc_size                         ; 105: an Alt-Svc value's alternative (M5's client, C4c)
    dd httpasm_decoder_io_size                      ; 106-109: content codings (M5's client, C5: compress/coding.asm)
    dd 0, 0, 0                                      ;  (three not used)
    dd httpasm_redirect_size                        ; 110-113: redirects and cookies (M5's client, C5)
    dd httpasm_cookie_request_size
    dd httpasm_cookie_size
    dd httpasm_cookies_options_size
    dd httpasm_md5_ctx_size                         ; 114: MD5, for HTTP Digest (C5: crypto/md5.asm)
    dd httpasm_challenge_size                       ; 115-117: HTTP authentication (C5: semantics/challenge.asm, digest.asm)
    dd httpasm_auth_param_size
    dd httpasm_digest_request_size
    dd httpasm_upstream_proxy_size                  ; 118-121: (C5) proxies: an upstream's (tunnel.asm)
    dd httpasm_socks_size                           ; 119: a SOCKS handshake (socks.asm)
    dd 0, 0
    dd httpasm_h2_limits_size                       ; 122: (2027-01-01) a server's HTTP/2 limits
    dd httpasm_server_times_size                    ; 123: (2027-01-01) a server's times
STRUCT_SIZES equ ($ - struct_sizes) / 4

section .text
global httpasm_struct_size:function (httpasm_struct_size.end - httpasm_struct_size)
align 16
httpasm_struct_size:
    xor     eax, eax
    cmp     edi, STRUCT_SIZES
    jae     .done
    lea     rcx, [rel struct_sizes]
    mov     eax, [rcx + rdi * 4]            ; edi is the zero-extended uint32_t
.done:
    ret
.end:
