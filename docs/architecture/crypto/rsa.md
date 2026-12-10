# RSA

RSA (RFC 8017) for signatures: RSASSA-PKCS1-v1_5 (certificates' sha256WithRSAEncryption and its kin) and RSASSA-PSS
with MGF1 (TLS 1.3's rsa_pss_rsae_* and rsa_pss_pss_*), moduli of 1,024 to 8,192 bits. HttpAsm has no RSA encryption
and no RSA key exchange: TLS 1.3 has none, and TLS 1.2's is forbidden (RFC 10015).

## Verifying

Every input is public, so verification runs in variable time. Products by MULX with ADCX/ADOX, or by MUL. A key's setup
needs about 13 KiB of stack, a verification about 7 KiB.

## Signing

The server's own key:

- **Preparing a key** (`httpasm_rsa_private_key_init`) checks its numbers - the primes, the CRT exponents, qinv - and
  makes a test signature that must verify under e, so inconsistent numbers are refused. It costs about one signature
  (0.59 ms at 2,048 bits): prepare a key once and keep it.
- **A signature uses the CRT with constant-time exponentiation:** fixed windows over the primes' whole width (5 bits
  up to 1,024-bit primes, 6 above), every table entry read.
- **Every signature is checked against faults** by verifying it under e before it is returned: a fault during the
  computation that would otherwise leak a prime (the Bellcore attack) gives a refused signature instead.
- **Stack:** a signature needs about 48 KiB (the window table of 64 entries at 4,096 bits each, whatever the key's
  size), a key's preparation about 56 KiB; both zero it before they return.

PSS signatures take the caller's salt - TLS 1.3's: random octets of the digest's length.

## Proven by

NIST's RSA vectors (CAVP), Wycheproof's RSA signature files (PKCS #1 v1.5 and PSS), RFC 8448's handshakes, x509-limbo's
RSA chains, and constant time under valgrind for signing.
