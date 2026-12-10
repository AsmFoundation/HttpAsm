# Randomness

`httpasm_random` fills a buffer from the kernel's generator: `getrandom(2)` with no flags, the urandom source, which
blocks only until the kernel's pool is first initialized at boot, then never. It serves TLS's randoms, ephemeral keys,
ticket keys and salts, QUIC's connection IDs and tokens, ECDSA's hedge, ML-KEM's and FFDHE's draws.

## Every path getrandom can take

- **Short reads:** a request over 32 MiB - 1, or a signal arriving once some octets were copied, returns fewer than
  asked; the rest is asked for again until the buffer is full.
- **Interruptions:** `-EINTR` before any octet is retried.
- **Refusals are returned, never spun on:** `-ENOSYS` on an old kernel, `-EPERM` from a sandbox's seccomp filter,
  `-EFAULT`, or `-EIO` when a filter answers with neither octets nor an error. **Nothing weaker is substituted,** and
  the buffer must then not be used.

The TLS engines take randomness through a callback (`httpasm_tls_random_fn`), and a failure ends the handshake with
internal_error: no handshake proceeds on a random value that was not drawn.

## Proven by

`tests/native/random` drives every path: fills of 0 octets to 64 MiB (which the kernel serves in two short reads),
calls cut short or interrupted by a 50-microsecond timer, and refusals from a seccomp filter (EPERM, ENOSYS, and a
filter that answers nothing).
