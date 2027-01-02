# The library

The library

**In this section:** [`httpasm_abi_version`](#httpasm_abi_version) · [`httpasm_version`](#httpasm_version) · [`httpasm_struct_size`](#httpasm_struct_size)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_abi_version"></a>

### `httpasm_abi_version`

```c
/* The ABI version of the loaded library. A program compiled against this header should refuse a
 * library whose version differs from HTTPASM_ABI_VERSION. Footgun: it is 0 in every prerelease,
 * and any of them may break the ABI, so there the check tells a prerelease from a release and not one
 * prerelease from another: take the header and the library from one package. */
uint32_t httpasm_abi_version(void);
```

<a id="httpasm_version"></a>

### `httpasm_version`

```c
/* (2027-01-02) The version of the loaded library, as its package has it: "0.1.0-prerelease2". For a log and for a report of a fault, and never for a decision: what a
 * version can do its functions say. The text is the library's, and stays for as long as that is loaded. What version a file is, without loading it:
 *     strings libhttpasm.so | grep '^HttpAsm [0-9]'
 * A library that somebody built from the sources says the version that these have, which the next package's may be. */
const char *httpasm_version(void);
```

<a id="httpasm_struct_size"></a>

### `httpasm_struct_size`

```c
/* The size of one of the ABI's structures, for bindings to check their copies: 1 httpasm_field,
 * 2 httpasm_request, 3 httpasm_h1_limits, 4 httpasm_response, 5 httpasm_response_head,
 * 6 httpasm_h1_chunked, 7 httpasm_server_options, 8 httpasm_hpack_output, 9 httpasm_client_response,
 * 10 httpasm_sha256_ctx, 11 httpasm_hmac_sha256_ctx, 12 httpasm_sha512_ctx,
 * 13 httpasm_hmac_sha384_ctx, 14 httpasm_aes_key, 15 httpasm_aes_gcm_key,
 * 16 httpasm_rsa_public_key, 17 httpasm_rsa_private_key, 18 httpasm_rsa_private_numbers,
 * 19 httpasm_ed25519_private_key, 20 httpasm_sha3_ctx, 21 httpasm_ed448_private_key,
 * 22 httpasm_hmac_sha512_ctx, 23 httpasm_asn1, 24 httpasm_pem, 25 httpasm_private_key,
 * 26 httpasm_certificate, 27 httpasm_public_key, 28 httpasm_tls13_record_key,
 * 29 httpasm_tls_extensions, 30 httpasm_tls13_hello, 31 httpasm_tls13_server_config,
 * 32 httpasm_tls13_event, 33 httpasm_tls13_connection, 34 httpasm_tls13_client_config,
 * 35 httpasm_tls13_ticket_keys, 36 httpasm_tls13_ticket_state, 37 httpasm_tls13_replay (its
 * header), 38 httpasm_tls13_client_options, 39 httpasm_tls_delegation, 40 httpasm_hpke_params,
 * 41 httpasm_hpke_context, 42 httpasm_tls_ech_key, 43 httpasm_tls_ech_config_params,
 * 44 httpasm_sha1_ctx, 45 httpasm_hmac_sha1_ctx, 46 httpasm_der, 47 httpasm_x509_extensions,
 * 48 httpasm_general_name, 49 httpasm_policy_information, 50 httpasm_policy_mapping,
 * 51 httpasm_distribution_point, 52 httpasm_access_description, 53 httpasm_crl,
 * 54 httpasm_crl_entry, 55 httpasm_crl_cursor, 56 httpasm_x509_crl_extensions, 57 httpasm_pkcs12,
 * 58 httpasm_trust_anchor, 59 httpasm_trust_store, 60 httpasm_trust_query,
 * 61 httpasm_path_options, 62 httpasm_path_policy, 63 httpasm_path_result,
 * 64 httpasm_chain_result, 65 httpasm_crl_record, 66 httpasm_crl_store, 67 httpasm_crl_query,
 * 68 httpasm_revocation, 69 httpasm_ocsp_response, 70 httpasm_ocsp_single, 71 httpasm_ocsp_cursor,
 * 72 httpasm_url, 73 httpasm_fetch_options, 74 httpasm_fetch_result, 75 httpasm_online_options,
 * 76 httpasm_online_stats, 77 httpasm_sct, 78 httpasm_sct_cursor, 79 httpasm_ct_log,
 * 80 httpasm_ct_input, 81 httpasm_ct_policy, 82 httpasm_ct_result, 83 httpasm_quic_key,
 * 84 httpasm_quic_frame, 85 httpasm_quic_params, 86 httpasm_quic_header_view,
 * 87 httpasm_address, 88 httpasm_quic_path, 89 httpasm_quic_config, 90 httpasm_quic_event,
 * 91 httpasm_quic_burst, 92 httpasm_quic_connection (HTTPASM_QUIC_CONNECTION_SIZE),
 * 93 httpasm_h3_event, 94 httpasm_h3_setting, 95 httpasm_h3_reader (HTTPASM_H3_READER_SIZE),
 * 96 httpasm_quic_seal_item, 97 httpasm_xdp_frame_view, 98 httpasm_xdp_stats,
 * 99 httpasm_upstream_member, 100 httpasm_upstream_options (phase G), 101 httpasm_proxy_route,
 * 102 httpasm_access_rule, 103 httpasm_proxy_options (phase G2), 104 httpasm_upstream_piece (M5's client, C2),
 * 105 httpasm_alt_svc (C4c), 106 httpasm_decoder_io, 110 httpasm_redirect, 111 httpasm_cookie_request,
 * 112 httpasm_cookie, 113 httpasm_cookies_options, 114 httpasm_md5_ctx, 115 httpasm_challenge,
 * 116 httpasm_auth_param, 117 httpasm_digest_request, 118 httpasm_upstream_proxy, 119 httpasm_socks (C5),
 * 122 httpasm_h2_limits, 123 httpasm_server_times (2027-01-01); 0 for any other value. */
uint32_t httpasm_struct_size(uint32_t which);
```
