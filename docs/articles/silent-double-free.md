# A double free the suite passed

*December 2026, milestone 4's step 6b.*

## What was found

While the QUIC server was being built, a defect turned up in code from milestone 1: the server's teardown
(`drain_queues`). An HTTP/2 connection that had closed while still owed two answers - a "zombie", kept alive until its
deferred answers arrive - was freed at the first of the two queued answers. The second answer then read the freed
connection, and freed it again.

**The suite had been green throughout.** Under glibc's ordinary allocator, freeing a block twice in that pattern
corrupts the heap quietly instead of failing, and nothing afterwards happened to trip over it.

## The fix, and the rule

The teardown now frees such a connection once, after the last answer it is owed. And because a test that cannot see a
double free cannot prove there is none, teardown is now tested under glibc's checked allocator:

- the tests that leave answers and zombie connections to a stop, a restart or a destroy are tagged `Heap=checked`;
- `tests/run-linux.sh` runs them again on both backends with `libc_malloc_debug.so` preloaded and `MALLOC_CHECK_=3`,
  where a double free, or a free of a pointer the allocator never gave, aborts the run;
- `MALLOC_PERTURB_` fills freed memory with a pattern, so a read of freed memory finds garbage rather than the old
  values.

## The wider lesson

Several of HttpAsm's checks exist because a defect can pass the ones before them: buffers that end at an inaccessible
page (a read one octet too far passes otherwise), every tier compared on the same inputs (two tiers can be wrong
differently), LeakSanitizer beside the fuzzers (a leak passes every functional test), and controls that prove a check
can fail (a stack too small must fault inside its guard page). See [Memory safety](../proof/memory.md).
