# The ASP.NET Core server over twelve starts: a turn's three phases, 2026-12-29 02:10

- Machine: Intel(R) Xeon(R) CPU E5-2690 v2 @ 3.00GHz, a virtual machine of 16 processors, whose host pins them so that 3 and 9 are one core, and 5 and 10 another. This run had the four for itself, another one worked on the other twelve all the while; kernel
  6.12.118+deb13-cloud-amd64; ASP.NET Core 10.0.16; h2load nghttp2/1.64.0
- Before: the library of ce4224ba, `main` without the change. Now: 07239a78, in which a worker on epoll reads from several connections, serves them, and then sends. The .NET side is the same in both, and so is the app
- [`starts.py`](../aspnetcore/starts.py): both servers on one processor whose second thread slept, in turn, h2load on the other core; each start is another draw of where a process has its code and its objects, so a figure is that of twelve. The report of one start each, with Kestrel beside them, is
  [0128](2026-12-29-0128-aspnetcore.md)

## `Inlined`

| scenario | before: cycles | now: cycles | now over before | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1 | 66,610 | 52,167 | 0.783 | 0.757 to 0.810 | 0.721, 0.869 | 0.774 | 1.037 |
| h1json | 76,008 | 52,570 | 0.692 | 0.669 to 0.715 | 0.621, 0.739 | 0.686 | 1.027 |
| h1p | 10,137 | 7,975 | 0.787 | 0.748 to 0.828 | 0.671, 0.948 | 0.789 | 1.001 |
| h2 | 9,789 | 8,837 | 0.903 | 0.850 to 0.959 | 0.747, 1.135 | 0.901 | 1.002 |

12 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:5,10 and 5:3,9. Processors that others kept busy as a turn began: median 2.5, at the most 9.1 of 16. This is a virtual machine; on its host others kept busy, through the turns that stand, 1.5 at the median and 2.9 at the most. 3 turns were made again.

- h1, each start: 0.816 0.812 0.869 0.823 0.826 0.734 0.752 0.744 0.796 0.721 0.737 0.782
- h1json, each start: 0.733 0.703 0.720 0.721 0.739 0.645 0.671 0.621 0.668 0.678 0.737 0.676
- h1p, each start: 0.728 0.948 0.776 0.671 0.765 0.894 0.777 0.763 0.788 0.808 0.786 0.771
- h2, each start: 0.872 1.021 0.898 0.884 0.858 0.955 0.863 1.135 0.915 0.919 0.747 0.823

## The rings (`SinglethreadDecoupled`, the default)

| scenario | before: cycles | now: cycles | now over before | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1 | 43,857 | 43,939 | 1.002 | 0.997 to 1.007 | 0.991, 1.016 | 1.000 | 1.026 |
| h1json | 45,820 | 46,011 | 1.004 | 0.998 to 1.010 | 0.990, 1.021 | 1.003 | 1.023 |
| h1p | 7,807 | 7,840 | 1.004 | 0.972 to 1.038 | 0.901, 1.095 | 1.011 | 1.003 |
| h2 | 8,307 | 8,391 | 1.010 | 0.994 to 1.027 | 0.955, 1.053 | 1.012 | 1.001 |

12 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:5,10 and 5:3,9. Processors that others kept busy as a turn began: median 1.8, at the most 4.4 of 16. This is a virtual machine; on its host others kept busy, through the turns that stand, 1.4 at the median and 3.0 at the most. 5 turns were made again.

- h1, each start: 1.014 1.001 1.004 1.007 0.992 1.000 1.005 1.004 1.016 0.992 0.996 0.991
- h1json, each start: 0.997 0.990 1.005 1.003 1.003 1.021 1.014 0.998 1.018 0.996 1.012 0.993
- h1p, each start: 0.954 0.960 1.037 1.004 1.082 1.033 1.095 1.056 0.981 0.901 0.999 0.967
- h2, each start: 0.992 0.985 0.955 1.025 1.053 1.019 1.044 1.042 1.008 1.011 1.013 0.981
