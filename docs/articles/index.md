# Articles

Stories behind some of HttpAsm's decisions: what was seen, what it turned out to be, and what changed because of it.

| Article | In short |
|---|---|
| [The HTTP/3 upload that stopped](upload-stall.md) | Two sound rules of QUIC's loss recovery that, together, could stall a stream for good - and the probe that unsticks it |
| [Opening a packet without its length showing](length-oblivious-open.md) | RFC 9001's side-channel MUST, two ways to meet it, and the levers that made the chosen one faster than OpenSSL's open |
| [Why the fastest sample lies](paired-rounds.md) | How the benchmark harness was itself tested before it was trusted, and a published figure that had to be corrected |
| [A double free the suite passed](silent-double-free.md) | Why teardown now runs under glibc's checked allocator |
