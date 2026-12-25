# httpclient.sh, 2026-12-25, a program's limit on its connections (CONNECTIONS=N)

- the question: who keeps a limit over HTTP/1.1, and how many workers carry it - the engine, which counts the requests and has every worker carry some of them; one worker, which has all of the limit; or each worker for a share of it
- kinds: `sockets` .NET's SocketsHttpHandler; `engine` HttpAsmHandler as it is: its engine counts; `one` the same handler with every limit whole on one worker, which counts by itself: a form of it built and tested the same day; `shares` the handler before that (53d22c032, with this bench): a share of the limit for each worker, one connection
  at the least, so more than the limit where that is no multiple of the workers
- scenarios: `crowd`, 256 requests in flight, 128 octets each; `crowd-64k`, 128 in flight, 64 KiB each; HTTP/1.1 over loopback, the answers read whole
- tree: 4b4e33c8; a virtual machine with 16 CPUs on worker1 (two Intel Xeon E5-2690 v2, whose 20 threads others use as well), Debian 13, Linux 6.12.118; .NET 10.0.16
- the client on CPUs 0-7 with 8 workers, httpasm-serve's 4 workers on 8-11; samples of 2 s after a warm-up of 2 s, one kind each, going round the limits, the scenarios and the kinds
- a sample counts only where the machine's host took less than 3 % of its processors meanwhile, and other work on it less than 8 %: 320 samples kept, 83 thrown away; in those that count the host took 0.4 % on average, others 0.1 %

## crowd: 256 requests in flight, 128 octets each

Requests a second, medians of the samples; behind them the client's processor time for a request, in microseconds.

| limit | .NET's handler | the engine | against .NET's | one worker | against .NET's | a share for each worker | its connections | us: .NET's | the engine | one worker | shares |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 9,136 | 11,052 | 1.21 | 10,198 | 1.12 | 77,401 | 8 | 223.7 | 183.5 | 214.8 | 91.3 |
| 2 | 17,841 | 20,870 | 1.17 | 24,824 | 1.39 | 76,260 | 8 | 182.0 | 136.3 | 117.4 | 92.3 |
| 4 | 37,772 | 41,108 | 1.09 | 32,476 | 0.86 | 76,693 | 8 | 139.7 | 102.5 | 92.1 | 93.1 |
| 8 | 75,166 | 73,890 | 0.98 | 39,509 | 0.53 | 79,341 | 8 | 96.3 | 85.8 | 75.5 | 90.3 |
| 16 | 126,252 | 120,294 | 0.95 | 37,854 | 0.30 | 123,718 | 16 | 57.7 | 62.8 | 79.1 | 61.7 |
| 32 | 137,189 | 161,825 | 1.18 | 38,016 | 0.28 | 174,497 | 32 | 52.4 | 46.1 | 78.4 | 42.4 |
| 64 | 126,610 | 186,425 | 1.47 | 41,067 | 0.32 | 182,471 | 64 | 53.6 | 39.5 | 73.3 | 40.5 |
| 256 | 134,524 | 186,487 | 1.39 | 46,560 | 0.35 | 200,057 | 256 | 50.1 | 38.5 | 46.8 | 35.8 |

## crowd-64k: 128 in flight, 64 KiB each

Requests a second, medians of the samples; behind them the client's processor time for a request, in microseconds.

| limit | .NET's handler | the engine | against .NET's | one worker | against .NET's | a share for each worker | its connections | us: .NET's | the engine | one worker | shares |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3,777 | 5,004 | 1.32 | 5,133 | 1.36 | 24,170 | 8 | 468.2 | 417.0 | 403.4 | 272.4 |
| 2 | 8,509 | 10,080 | 1.18 | 11,964 | 1.41 | 24,858 | 8 | 353.5 | 310.2 | 249.5 | 270.4 |
| 4 | 19,118 | 19,153 | 1.00 | 15,822 | 0.83 | 25,825 | 8 | 264.4 | 273.6 | 200.9 | 250.7 |
| 8 | 31,191 | 24,864 | 0.80 | 16,518 | 0.53 | 24,780 | 8 | 206.1 | 269.5 | 206.3 | 257.2 |
| 16 | 34,888 | 29,744 | 0.85 | 15,601 | 0.45 | 36,114 | 16 | 185.2 | 229.8 | 230.8 | 188.4 |
| 32 | 43,396 | 41,503 | 0.96 | 15,767 | 0.36 | 40,725 | 32 | 144.5 | 162.9 | 228.2 | 165.5 |
| 64 | 36,363 | 36,880 | 1.01 | 10,049 | 0.28 | 37,643 | 64 | 166.8 | 181.3 | 368.2 | 178.9 |
| 256 | 34,715 | 32,454 | 0.93 | 12,459 | 0.36 | 35,162 | 256 | 178.3 | 208.6 | 284.7 | 193.5 |

## A few connections on one worker

The same question for limits of four and fewer: whether one worker should carry them, though the engine counts. One thread finds the next answer there while it is at the last; spread, each connection has a worker to itself, which sleeps between two answers and is woken for each. The tree is d474a29a with that rule in it, the client on
CPUs 0-11 with 16 workers, the server on 12-15, the rest as above: 139 samples kept, in which the host took 0.4 % on average, others 0.1 %. It costs less, and there are fewer requests: the rule was taken out again.

| scenario | limit | .NET's handler | the engine, every worker | the engine, one worker | one worker that counts by itself | us: .NET's | every worker | one worker | counts by itself |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| crowd | 1 | 7,430 | 10,668 | 10,114 | 9,251 | 266.6 | 180.2 | 184.0 | 232.4 |
| crowd | 2 | 15,160 | 20,973 | 20,246 | 29,742 | 203.5 | 137.9 | 134.3 | 98.2 |
| crowd | 4 | 37,846 | 41,158 | 37,578 | 30,794 | 140.3 | 102.5 | 83.8 | 96.9 |
| crowd-64k | 1 | 3,596 | 5,250 | 4,764 | 4,857 | 476.2 | 387.6 | 430.7 | 426.9 |
| crowd-64k | 2 | 8,462 | 10,482 | 8,276 | 10,732 | 355.5 | 293.1 | 300.1 | 270.7 |
| crowd-64k | 4 | 18,442 | 18,944 | 15,954 | 15,462 | 265.4 | 279.9 | 219.6 | 206.5 |
| large | 2 | 1,489 | 2,496 | 2,032 | 2,194 | 1,442 | 1,107 | 1,042 | 1,017 |
| large | 4 | 2,233 | 2,282 | 2,171 | 2,078 | 1,478 | 1,351 | 1,182 | 1,079 |

`large` is 4 in flight, 1 MiB each.

## Beside an answer that lasts

One event stream is open. 200 requests go one after the other, then 25 crowds, each as many at once as the limit leaves connections for (64 at the most). A request that has no answer after two seconds waits for the event stream: nothing else there takes longer than a moment. 16 workers. With shares one request of the crowds waited: a post goes for a connection that idles, and only one that finds none is handed to the worker whose
turn it is, which may be the event stream's. `HttpClientConnectionsTests.WaitsForNoAnswerThatLasts` has event streams hold all connections but one, where that is most of a crowd.

```text
sockets  limit    2: one after the other   0 of 200 waited for the event stream, the slowest answer     9.7 ms; crowds of  1:    0 of 25 waited; 2 connections at the most
workers  limit    2: one after the other   0 of 200 waited for the event stream, the slowest answer     8.0 ms; crowds of  1:    0 of 25 waited; 2 connections at the most
shares   limit    2: one after the other   0 of 200 waited for the event stream, the slowest answer     8.0 ms; crowds of  1:    0 of 25 waited; 2 connections at the most
sockets  limit   10: one after the other   0 of 200 waited for the event stream, the slowest answer     7.1 ms; crowds of  9:    0 of 225 waited; 9 connections at the most
workers  limit   10: one after the other   0 of 200 waited for the event stream, the slowest answer     8.0 ms; crowds of  9:    0 of 225 waited; 7 connections at the most
shares   limit   10: one after the other   0 of 200 waited for the event stream, the slowest answer     7.3 ms; crowds of  9:    1 of 225 waited; 6 connections at the most
sockets  limit   20: one after the other   0 of 200 waited for the event stream, the slowest answer     8.2 ms; crowds of 19:    0 of 475 waited; 19 connections at the most
workers  limit   20: one after the other   0 of 200 waited for the event stream, the slowest answer     8.2 ms; crowds of 19:    0 of 475 waited; 13 connections at the most
shares   limit   20: one after the other   0 of 200 waited for the event stream, the slowest answer     7.9 ms; crowds of 19:    0 of 475 waited; 14 connections at the most
sockets  limit   32: one after the other   0 of 200 waited for the event stream, the slowest answer     6.6 ms; crowds of 31:    0 of 775 waited; 31 connections at the most
workers  limit   32: one after the other   0 of 200 waited for the event stream, the slowest answer     8.2 ms; crowds of 31:    0 of 775 waited; 22 connections at the most
shares   limit   32: one after the other   0 of 200 waited for the event stream, the slowest answer     6.9 ms; crowds of 31:    0 of 775 waited; 21 connections at the most
sockets  limit   64: one after the other   0 of 200 waited for the event stream, the slowest answer     6.0 ms; crowds of 63:    0 of 1575 waited; 63 connections at the most
workers  limit   64: one after the other   0 of 200 waited for the event stream, the slowest answer     7.3 ms; crowds of 63:    0 of 1575 waited; 45 connections at the most
shares   limit   64: one after the other   0 of 200 waited for the event stream, the slowest answer     7.2 ms; crowds of 63:    0 of 1575 waited; 38 connections at the most
sockets  limit  128: one after the other   0 of 200 waited for the event stream, the slowest answer     6.6 ms; crowds of 64:    0 of 1600 waited; 64 connections at the most
workers  limit  128: one after the other   0 of 200 waited for the event stream, the slowest answer     7.3 ms; crowds of 64:    0 of 1600 waited; 51 connections at the most
shares   limit  128: one after the other   0 of 200 waited for the event stream, the slowest answer     7.2 ms; crowds of 64:    0 of 1600 waited; 46 connections at the most
sockets  limit  256: one after the other   0 of 200 waited for the event stream, the slowest answer    10.4 ms; crowds of 64:    0 of 1600 waited; 58 connections at the most
workers  limit  256: one after the other   0 of 200 waited for the event stream, the slowest answer     8.6 ms; crowds of 64:    0 of 1600 waited; 38 connections at the most
shares   limit  256: one after the other   0 of 200 waited for the event stream, the slowest answer     7.5 ms; crowds of 64:    0 of 1600 waited; 42 connections at the most
```

## The samples that count

Requests a second, in the order they were taken.

| workers | scenario | limit | kind | samples |
|---:|---|---:|---|---|
| 8 | crowd | 1 | sockets | 8475, 4167, 10162, 9394, 9136 |
| 8 | crowd | 1 | engine | 11052, 8474, 8684, 11538, 12462 |
| 8 | crowd | 1 | one | 10172, 10198, 11712, 10810, 9966 |
| 8 | crowd | 1 | shares | 66276, 77907, 77401, 80435, 75828 |
| 8 | crowd | 2 | sockets | 17841, 17397, 20416, 19171, 17037 |
| 8 | crowd | 2 | engine | 19942, 21524, 22173, 18367, 20870 |
| 8 | crowd | 2 | one | 22240, 29740, 34379, 24824, 19974 |
| 8 | crowd | 2 | shares | 76260, 80846, 69398, 83451, 71341 |
| 8 | crowd | 4 | sockets | 35800, 36731, 37772, 41657, 40960 |
| 8 | crowd | 4 | engine | 34333, 41243, 41108, 37823, 43031 |
| 8 | crowd | 4 | one | 32349, 37410, 34752, 30012, 32476 |
| 8 | crowd | 4 | shares | 70290, 76693, 75067, 80691, 82361 |
| 8 | crowd | 8 | sockets | 75166, 85133, 51603, 86709, 73893 |
| 8 | crowd | 8 | engine | 59117, 75658, 74702, 73890, 72088 |
| 8 | crowd | 8 | one | 39795, 33320, 29268, 39509, 39672 |
| 8 | crowd | 8 | shares | 80293, 73946, 77452, 79341, 82415 |
| 8 | crowd | 16 | sockets | 115995, 114340, 126252, 134159, 126968 |
| 8 | crowd | 16 | engine | 100898, 106565, 125019, 120294, 133042 |
| 8 | crowd | 16 | one | 31562, 37854, 30059, 42261, 42040 |
| 8 | crowd | 16 | shares | 87627, 129981, 109279, 123718, 136208 |
| 8 | crowd | 32 | sockets | 99439, 112005, 148460, 137189, 148676 |
| 8 | crowd | 32 | engine | 171540, 161110, 161825, 167904, 142721 |
| 8 | crowd | 32 | one | 27006, 33404, 38016, 41399, 44765 |
| 8 | crowd | 32 | shares | 131063, 177044, 174497, 169267, 182162 |
| 8 | crowd | 64 | sockets | 113822, 144256, 97570, 149800, 126610 |
| 8 | crowd | 64 | engine | 163006, 186425, 181623, 193608, 209316 |
| 8 | crowd | 64 | one | 41067, 45994, 29456, 41781, 40354 |
| 8 | crowd | 64 | shares | 191249, 160657, 182471, 179196, 215382 |
| 8 | crowd | 256 | sockets | 119386, 130389, 157131, 167340, 134524 |
| 8 | crowd | 256 | engine | 177840, 165007, 234716, 221812, 186487 |
| 8 | crowd | 256 | one | 52406, 42538, 46560, 46422, 58071 |
| 8 | crowd | 256 | shares | 183864, 200057, 243776, 221178, 175873 |
| 8 | crowd-64k | 1 | sockets | 3777, 4566, 3397, 3587, 4170 |
| 8 | crowd-64k | 1 | engine | 3916, 5037, 5279, 5004, 4741 |
| 8 | crowd-64k | 1 | one | 5243, 5133, 5318, 4991, 5132 |
| 8 | crowd-64k | 1 | shares | 21747, 26988, 28170, 22269, 24170 |
| 8 | crowd-64k | 2 | sockets | 8112, 9196, 10431, 8509, 7367 |
| 8 | crowd-64k | 2 | engine | 9324, 10080, 11307, 10270, 9988 |
| 8 | crowd-64k | 2 | one | 9134, 11964, 13526, 10908, 12477 |
| 8 | crowd-64k | 2 | shares | 21214, 24858, 22099, 26940, 27601 |
| 8 | crowd-64k | 4 | sockets | 17234, 19118, 21374, 19878, 13425 |
| 8 | crowd-64k | 4 | engine | 17303, 19696, 19153, 18953, 20906 |
| 8 | crowd-64k | 4 | one | 13347, 15822, 17396, 14242, 17337 |
| 8 | crowd-64k | 4 | shares | 25494, 25825, 27961, 20528, 27491 |
| 8 | crowd-64k | 8 | sockets | 31191, 27552, 33613, 30739, 35537 |
| 8 | crowd-64k | 8 | engine | 24721, 24864, 28347, 23957, 28081 |
| 8 | crowd-64k | 8 | one | 16518, 15751, 16149, 16946, 16664 |
| 8 | crowd-64k | 8 | shares | 21895, 21715, 24780, 25771, 26210 |
| 8 | crowd-64k | 16 | sockets | 25049, 34889, 34888, 17592, 42488 |
| 8 | crowd-64k | 16 | engine | 27503, 29744, 28547, 32126, 36270 |
| 8 | crowd-64k | 16 | one | 15442, 13608, 16383, 15601, 16939 |
| 8 | crowd-64k | 16 | shares | 23405, 34069, 36114, 36811, 39935 |
| 8 | crowd-64k | 32 | sockets | 32892, 33891, 43759, 43939, 43396 |
| 8 | crowd-64k | 32 | engine | 33452, 32754, 41503, 43417, 42293 |
| 8 | crowd-64k | 32 | one | 11732, 15767, 12443, 17314, 16446 |
| 8 | crowd-64k | 32 | shares | 34765, 29186, 40725, 40803, 43776 |
| 8 | crowd-64k | 64 | sockets | 36363, 40322, 33548, 30089, 38570 |
| 8 | crowd-64k | 64 | engine | 36880, 41586, 39957, 30930, 32678 |
| 8 | crowd-64k | 64 | one | 8368, 9763, 10049, 10968, 12302 |
| 8 | crowd-64k | 64 | shares | 34487, 37643, 42170, 40205, 35986 |
| 8 | crowd-64k | 256 | sockets | 36198, 34715, 38472, 33716, 31948 |
| 8 | crowd-64k | 256 | engine | 32454, 28985, 38666, 38416, 29100 |
| 8 | crowd-64k | 256 | one | 10321, 8430, 15033, 12459, 13294 |
| 8 | crowd-64k | 256 | shares | 34282, 30951, 38056, 38419, 35162 |
| 16 | crowd | 1 | sockets | 7374, 9192, 7487, 6652 |
| 16 | crowd | 1 | engine, every worker | 11205, 11925, 10132, 8005 |
| 16 | crowd | 1 | engine, one worker | 10114, 11670, 9890, 11458, 7532 |
| 16 | crowd | 1 | one | 9251, 11961, 7601 |
| 16 | crowd | 2 | sockets | 15160, 20743, 13534 |
| 16 | crowd | 2 | engine, every worker | 20973, 21374, 19526, 21877, 18380 |
| 16 | crowd | 2 | engine, one worker | 20890, 27930, 18232, 20246, 19833 |
| 16 | crowd | 2 | one | 23163, 37279, 17969, 31462, 29742 |
| 16 | crowd | 4 | sockets | 37542, 34046, 38150, 42714 |
| 16 | crowd | 4 | engine, every worker | 37822, 45873, 41158 |
| 16 | crowd | 4 | engine, one worker | 36085, 39072, 46044, 25854 |
| 16 | crowd | 4 | one | 30871, 31789, 30717, 24829 |
| 16 | crowd-64k | 1 | sockets | 3596, 3998, 2579, 3788, 3395 |
| 16 | crowd-64k | 1 | engine, every worker | 5390, 5193, 5250, 5312, 4734 |
| 16 | crowd-64k | 1 | engine, one worker | 5504, 5177, 3084, 4764, 4358 |
| 16 | crowd-64k | 1 | one | 4857, 5700, 3772, 5361, 4550 |
| 16 | crowd-64k | 2 | sockets | 8845, 9305, 8462, 8369, 7028 |
| 16 | crowd-64k | 2 | engine, every worker | 10872, 11104, 8712, 10091 |
| 16 | crowd-64k | 2 | engine, one worker | 8091, 9673, 8174, 8378 |
| 16 | crowd-64k | 2 | one | 11434, 10088, 10665, 14107, 10732 |
| 16 | crowd-64k | 4 | sockets | 18744, 18513, 18372, 13046 |
| 16 | crowd-64k | 4 | engine, every worker | 19872, 18944, 17644 |
| 16 | crowd-64k | 4 | engine, one worker | 15359, 17153, 16550, 12485 |
| 16 | crowd-64k | 4 | one | 16265, 15770, 15155, 11349 |
| 16 | large | 2 | sockets | 1431, 1590, 1439, 1489, 1645 |
| 16 | large | 2 | engine, every worker | 2496, 2747, 2270, 2647, 2175 |
| 16 | large | 2 | engine, one worker | 1935, 2249, 1712, 2555, 2032 |
| 16 | large | 2 | one | 2162, 2665, 2194, 2418, 1878 |
| 16 | large | 4 | sockets | 2495, 2532, 2233, 1818, 1614 |
| 16 | large | 4 | engine, every worker | 2234, 2579, 2331, 2125 |
| 16 | large | 4 | engine, one worker | 2171, 2408, 2549, 1809, 1738 |
| 16 | large | 4 | one | 2119, 2021, 2078 |
