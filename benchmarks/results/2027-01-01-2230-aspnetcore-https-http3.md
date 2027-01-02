# The ASP.NET Core server beside Kestrel over HTTPS and HTTP/3, 2027-01-01 22:30

- Machine: Intel(R) Xeon(R) CPU E5-2690 v2 @ 3.00GHz, a virtual machine of 16 processors; kernel 6.12.118+deb13-cloud-amd64; ASP.NET Core 10.0.16; h2load nghttp2/1.64.0 over TCP and 1.71.0 over HTTP/3; Kestrel's QUIC is .NET's libmsquic
- HttpAsm: 3b3902a5c, the default model (`ring`); the certificate of both servers is ECDSA on P-256, and h2load takes TLS 1.3
- [`starts.py`](../aspnetcore/starts.py): both servers on processor 3, in turn, the load on 8 to 15. Each start is another draw of where a process has its code and its objects, so a figure is that of all of them. Over HTTP/3 both live in a scope of systemd's with that one processor, for msquic gives its threads processors of their own, whatever the process was given

`h1`: 256 connections, one request at a time on each. `h2`: 64 connections with 32 streams. `h3`: 4 connections with 32 streams, for that is where a request costs Kestrel least (below). `-tls`: the same over HTTPS. `h1v-tls` and `h3v`: a visit: a client connects, which is a whole handshake, asks for 128 octets and leaves, and the next one
comes; at 64 places over HTTP/1.1, at 32 over HTTP/3.

| scenario | kestrel: cycles | ours: cycles | ours over kestrel | 95% of the time within | a single start: least and most | by the pairs | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| h1 | 88,742 | 46,904 | 0.529 | 0.513 to 0.544 | 0.462, 0.562 | 0.516 | 0.422 |
| h2 | 21,672 | 8,931 | 0.412 | 0.392 to 0.433 | 0.352, 0.476 | 0.409 | 0.499 |
| h1-tls | 199,392 | 55,589 | 0.279 | 0.264 to 0.294 | 0.216, 0.314 | 0.295 | 0.212 |
| h2-tls | 39,120 | 9,060 | 0.232 | 0.226 to 0.237 | 0.210, 0.245 | 0.224 | 0.348 |
| h3 | 205,788 | 15,405 | 0.075 | 0.067 to 0.083 | 0.059, 0.104 | 0.070 | 0.174 |
| h1v-tls | 2,926,300 | 784,162 | 0.268 | 0.263 to 0.273 | 0.251, 0.281 | 0.266 | 0.391 |
| h3v | 5,362,913 | 1,468,459 | 0.274 | 0.269 to 0.278 | 0.257, 0.283 | 0.274 | 0.610 |

12 starts of both servers, 4 rounds of two turns of 0.8 s in each; the servers' processor and h2load's by turns 3:8-15. Processors that others kept busy as a turn began: median 0.0, at the most 1.2 of 16.

- h1, each start: 0.509 0.552 0.540 0.529 0.528 0.552 0.562 0.537 0.462 0.524 0.540 0.516
- h2, each start: 0.426 0.450 0.412 0.378 0.391 0.453 0.352 0.476 0.392 0.409 0.389 0.435
- h1-tls, each start: 0.293 0.288 0.304 0.279 0.314 0.287 0.269 0.285 0.286 0.216 0.267 0.272
- h2-tls, each start: 0.230 0.232 0.226 0.236 0.238 0.234 0.238 0.241 0.224 0.210 0.245 0.226
- h3, each start: 0.067 0.089 0.074 0.076 0.081 0.060 0.095 0.080 0.067 0.104 0.059 0.060
- h1v-tls, each start: 0.273 0.257 0.265 0.278 0.279 0.259 0.268 0.281 0.266 0.266 0.251 0.275
- h3v, each start: 0.277 0.276 0.283 0.257 0.270 0.281 0.282 0.271 0.283 0.265 0.270 0.273

## HTTP/3 over few connections

Cycles of a request over HTTP/3, 32 streams on each connection, 3 starts of both servers:

| connections | kestrel | ours |
|---:|---:|---:|
| 1 | 163,304 | 29,276 |
| 2 | 163,947 | 18,288 |
| 4 | 191,259 | 15,073 |
| 8 | 173,649 | 14,081 |
