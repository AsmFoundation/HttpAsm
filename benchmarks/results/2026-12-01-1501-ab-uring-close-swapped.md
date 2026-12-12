# ab.sh, 2026-12-01 15:01
- a: /mnt/k/source/HttpAsm.wt-gateway (?), HELLO_IO=uring
- b, b2: /mnt/k/source/HttpAsm.wt-g1base (?), HELLO_IO=uring
- a is the working tree of phase G2 (G1 b6fbc615 plus G2, the commit adding this report); b and b2 are afe8faa3, the branch's commit before G1 (main's code at f1a23ba9 plus docs): the trees swapped, to tell the builds from their positions
- 13th Gen Intel(R) Core(TM) i9-13900K, kernel 5.15.153.1-microsoft-standard-WSL2; 4 workers on CPUs 0-3, load on 8-15; 5 rounds of 10 s
- a: 4 io_uring rings
- b: 4 io_uring rings
- b2: 4 io_uring rings

- round 1 h1-close a: 85272 29.79
- round 1 h1-close b: 63975 32.30
- round 1 h1-close b2: 76164 30.79
- round 2 h1-close a: 78148 29.31
- round 2 h1-close b: 57744 31.89
- round 2 h1-close b2: 76365 32.12
- round 3 h1-close a: 85804 32.49
- round 3 h1-close b: 60512 32.07
- round 3 h1-close b2: 78260 30.64
- round 4 h1-close a: 79878 30.11
- round 4 h1-close b: 60753 29.90
- round 4 h1-close b2: 74730 31.67
- round 5 h1-close a: 76583 30.74
- round 5 h1-close b: 57082 30.58
- round 5 h1-close b2: 76022 30.69

| scenario | server | requests/s | CPU µs/request |
|---|---|---:|---:|
| h1-close | a | 79878 | 30.11 |
| h1-close | b | 60512 | 31.89 |
| h1-close | b2 | 76164 | 30.79 |
