# Randomness

Randomness: the kernel's generator (getrandom(2), the urandom source), for TLS randoms, ephemeral keys and ticket keys.

**In this section:** [`httpasm_random`](#httpasm_random)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_random"></a>

### `httpasm_random`

```c
/* Fills buffer[0..length) with random octets, continuing through short reads and signals.
 * Returns 0, or -errno when the kernel refuses (-ENOSYS, -EPERM from a sandbox's seccomp filter,
 * -EFAULT, or -EIO when a filter answers with neither octets nor an error): nothing weaker is
 * substituted, and the buffer must then not be used. */
int httpasm_random(void *buffer, size_t length);
```
