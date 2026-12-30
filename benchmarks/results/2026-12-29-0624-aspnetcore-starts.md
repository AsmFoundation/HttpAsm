# The ASP.NET Core server over many starts: an `HttpContext` of its own, 2026-12-29 06:24

- Machine: Intel(R) Xeon(R) CPU E5-2690 v2 @ 3.00GHz, a virtual machine of 16 processors, whose host pins them so that 3 and 9 are one core, and 5 and 10 another; kernel 6.12.118+deb13-cloud-amd64; ASP.NET Core 10.0.16; h2load nghttp2/1.64.0. The host was not quiet: what others did there meanwhile stands behind each table
- Now: b080b2aa, `main`, which uses all that an application is given of a request again for the next one. Own: the same with an `HttpContext` of the server's own, made with each request and cut off as it ends. The library is the same in both, and so is the app
- [`starts.py`](../aspnetcore/starts.py): both servers on one processor whose second thread slept, in turn, h2load on the other core; each start is another draw of where a process has its code and its objects, so a figure is that of all of them

Taken together, own over now, in the default model: HTTP/2 1.028 (1.012 to 1.043) and pipelined 1.044 (1.023 to 1.066) over the 36 starts of the first two tables, HTTP/1.1 1.009 and a JSON answer 0.995 over twelve.

## The rings (`SinglethreadDecoupled`, the default)

| scenario | now: cycles | own: cycles | own over now | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1 | 42,649 | 43,023 | 1.009 | 0.999 to 1.018 | 0.981, 1.037 | 1.013 | 0.978 |
| h1json | 44,767 | 44,540 | 0.995 | 0.989 to 1.001 | 0.978, 1.007 | 0.989 | 0.974 |
| h1p | 7,315 | 7,549 | 1.032 | 1.009 to 1.056 | 0.985, 1.140 | 1.033 | 0.980 |
| h2 | 8,126 | 8,372 | 1.030 | 1.011 to 1.050 | 0.979, 1.100 | 1.024 | 0.985 |

12 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:5,10 and 5:3,9. Processors that others kept busy as a turn began: median 0.0, at the most 12.3 of 16. This is a virtual machine; on its host others kept busy, through the turns that stand, 1.3 at the median and 2.9 at the most. 6 turns were made again.

- h1, each start: 1.014 1.037 0.981 1.001 0.999 1.025 0.997 1.028 1.016 1.002 1.016 0.992
- h1json, each start: 0.997 1.003 0.978 0.982 0.994 1.007 1.005 1.002 0.992 1.007 0.981 0.992
- h1p, each start: 1.006 1.140 0.985 0.990 1.029 0.997 1.051 1.017 1.062 1.033 1.039 1.044
- h2, each start: 1.021 1.053 0.979 0.992 1.021 1.017 1.012 1.042 1.041 1.071 1.019 1.100

## The rings again, the two that cost something, twice as many starts

| scenario | now: cycles | own: cycles | own over now | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1p | 7,645 | 8,029 | 1.050 | 1.020 to 1.081 | 0.924, 1.314 | 1.048 | 1.000 |
| h2 | 8,278 | 8,497 | 1.026 | 1.005 to 1.048 | 0.910, 1.126 | 1.041 | 1.000 |

24 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:5,10 and 5:3,9. Processors that others kept busy as a turn began: median 0.0, at the most 5.5 of 16. This is a virtual machine; on its host others kept busy, through the turns that stand, 3.2 at the median and 8.9 at the most. 29 turns were made again.

- h1p, each start: 1.024 1.062 1.108 0.972 1.074 1.080 1.019 1.060 1.075 1.079 1.072 1.041 1.083 1.064 1.065 1.163 1.053 0.924 1.020 0.957 1.314 0.950 1.020 0.987
- h2, each start: 0.985 1.062 1.030 0.910 1.071 1.053 1.024 0.951 1.075 1.008 1.111 1.067 1.028 1.122 0.988 1.028 1.024 1.021 0.999 0.984 0.981 0.986 1.033 1.126

## `Inlined`

| scenario | now: cycles | own: cycles | own over now | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1 | 46,862 | 46,862 | 1.000 | 0.983 to 1.017 | 0.978, 1.088 | 1.014 | 0.976 |
| h1json | 47,213 | 47,464 | 1.005 | 0.995 to 1.015 | 0.961, 1.029 | 1.004 | 0.971 |
| h1p | 7,150 | 7,195 | 1.006 | 0.973 to 1.040 | 0.899, 1.104 | 1.009 | 0.976 |
| h2 | 8,320 | 8,030 | 0.965 | 0.933 to 0.999 | 0.853, 1.040 | 0.969 | 0.981 |

12 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:5,10 and 5:3,9. Processors that others kept busy as a turn began: median 3.1, at the most 12.0 of 16. This is a virtual machine; on its host others kept busy, through the turns that stand, 2.1 at the median and 3.0 at the most. 17 turns were made again.

- h1, each start: 1.088 0.990 0.988 0.983 1.013 0.996 0.988 1.016 0.991 0.993 0.981 0.978
- h1json, each start: 0.998 1.008 1.011 1.006 0.999 1.000 1.001 1.029 1.018 1.020 0.961 1.016
- h1p, each start: 1.028 0.993 1.012 0.920 1.022 1.029 1.104 0.899 1.025 1.056 1.040 0.965
- h2, each start: 1.010 0.979 1.008 0.916 0.970 0.995 0.990 0.853 0.890 1.040 1.013 0.937

## Where the cycles of a pipelined request go

The default model, pipelined, six starts of each, `perf record` by function, cycles of one request:

| whose | now | own | more |
|---|---:|---:|---:|
| the kernel | 4,045 | 4,523 | +478 |
| `libhttpasm.so` | 1,815 | 1,808 | -7 |
| compiled C# (the server, ASP.NET Core, .NET's library) | 1,625 | 1,399 | -226 |
| .NET's runtime with its allocator and stubs, and the C library | 258 | 389 | +131 |
| all | 7,743 | 8,119 | +377 |

The system calls are the same, counted over six more starts of each: of 100 pipelined requests 6.4 sends, 6.4 receives and 14.8 calls in all beside 15.0, over HTTP/2 3.2, 3.2 and 8.8 beside 8.9. What differs is memory, counted by the hardware over eight starts of each, one pipelined request:

| | the kernel's cycles | own over now | lines into the first cache | into the second | from memory |
|---|---:|---:|---:|---:|---:|
| now | 3,013 | | 124.6 | 97.3 | 10.2 |
| own | 3,214 | 1.065 (1.016 to 1.116) | 134.8 | 109.2 | 14.4 |
| now, .NET's first generation of 256 KiB | 3,120 | | 119.2 | 99.7 | 11.0 |
| own, .NET's first generation of 256 KiB | 3,641 | 1.165 (1.086 to 1.250) | 144.4 | 130.6 | 15.2 |

## Time slices

The worker and its taker share the processor here. Both servers' cost over slices of their own, set from outside (`sched_setattr`, Linux 6.12), `main`'s build, four starts, cycles over those with the kernel's own slice, worker's and taker's in ms:

| | 0.1 and 0.1 | 0.3 and 0.3 | 1 and 1 | 10 and 10 | 3 and 0.1 | 0.1 and 3 |
|---|---:|---:|---:|---:|---:|---:|
| pipelined | 0.991 | 1.141 (0.825 to 1.577) | 1.000 | 0.973 | 0.988 | 0.971 |
| HTTP/2 | 1.001 | 1.038 | 0.991 | 1.017 | 0.979 | 1.029 |

A change of threads brings 127 to 190 pipelined requests with any of them, and 110 to 136 over HTTP/2: how requests arrive says that, and no slice does.
