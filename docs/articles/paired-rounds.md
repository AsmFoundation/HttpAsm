# Why the fastest sample lies

*November and December 2026.*

## Testing the harness first

Before any benchmark decided anything, the harness itself had to be shown valid on the machine it runs on - an
i9-13900K under WSL2, shared with other work. On 2026-11-26 its instruments were tested against known answers:
identical code must read as noise; a version known to be faster must read as faster; a build slowed by exactly one extra
micro-operation per loop iteration (about 11%) must read as slower.

One 41-round run, judged three ways:

| Rule | Verdicts on identical code |
|---|---|
| **The fastest sample** of each side | faster four times, slower once - when the two fastest samples tie, the A/A gap reads 0, and any ratio counts |
| **Unpaired medians** | right, but the A/A interval spanned ±10%: a real 8% gain would read as noise |
| **Paired rounds** - each round's ratio of two measurements taken milliseconds apart | right, with an A/A interval of about ±2%: the host's drift hits both sides of a round alike |

So every verdict since comes from paired rounds, with an A/A twin's interval as the bar.

## One process is not enough

Comparing two builds, identical code loaded at another address ran up to 12% faster or slower in one process -
branch-predictor and cache-set aliasing - and every process loads the builds at new random addresses. Against an
identical copy of the build, one process gave a wrong verdict in 6 of 220 comparisons (2.7%), in random directions;
**requiring three processes to agree gave none.** That became the rule for keeping a change: three processes, one
verdict.

The slowed build tested the other side: the extra micro-operation was proven slower at 256 and 4,096 octets by all three
processes, not proven at 1,024 (two of three), and not detectable at 100 octets and below, where the loop runs three
times or fewer and the cost is under 4%. Unchanged code was never proven different. Intel SDE counted exactly one more
instruction per iteration, and llvm-mca predicted +11.0% against +10.7-12.6% measured.

## A figure that had to be corrected

On 2026-12-01 the TLS suite published TLS 1.3 resumption at 5.0x OpenSSL 3.5.9. On 2026-12-04, adding TLS 1.2's rows,
the rival's code was read again: the benchmark freed each OpenSSL connection without the shutdown flags that mark its
session resumable, so OpenSSL's "resumptions" (569 and 740 µs) had been full handshakes. With the flags set, and the
rival's session reuse checked before the row is timed, OpenSSL resumes in 326 µs: **the 5.0x was 2.9x.** The record was
corrected where it was published, and every rival row now checks that the rival did the same work before it is timed.

See [Method](../benchmarks/method.md).
