# What a client pays for cookies and redirects

Before each request a client asks its store which cookies go along, on whatever thread the request is made. After an
answer it stores what the answer set, and after a 3xx it works out where to go on. `cookies-bench` times these three
beside what .NET's own handler uses for them: `CookieContainer` and `Uri`.

| File | What it is |
|---|---|
| `Program.cs` | The program. It times; its head has the options. |
| `cookies.sh` | Builds it, the library and two rival stores, and runs it over the three. |
| `rivals.py` | Turns a copy of `cookies.asm` into a rival: the same store, whose readers take the writers' spinlock, or a `pthread_rwlock_t`. |

## The scenarios

| Scenario | One operation |
|---|---|
| `write, empty` | The Cookie value of a request, from a store that holds nothing |
| `write, none of 100` | ... from one that holds 100 cookies of other hosts |
| `write, 1`, `write, 10`, `write, 100` | ... with so many cookies for the request, each with a value of 32 octets |
| `write, 10, received` | The same with 10, while the last thread receives new values of one of them without a pause |
| `receive, 0` | Two Set-Cookie values: one sets a cookie where there was none, one takes it back |
| `receive, 1`, `receive, 10`, `receive, 100` | A Set-Cookie value that replaces one of so many: a session's, new each time |
| `redirect, path`, `redirect, relative`, `redirect, absolute` | A 302 judged, its Location resolved, and the next request's host, port and target known |
| `redirect, fragment` | The same with a request whose URI has a fragment, which the Location takes along: .NET parses the URI twice then |
| `redirect, long` | The same with a sign-in's Location: OpenID Connect's parameters, a state and a nonce, 765 octets |

## How it measures

- **The answers come first:** every contender answers each scenario once, and the program ends when two differ.
- **In turns:** one process holds .NET's types and every library. A round times each of them once, in a new order; a
  ratio is made within a round, and the report shows the median, the least and the most of all rounds.
- **On one thread and on four,** each on a CPU of its own. The time is one operation's on one thread: a store whose
  threads do not wait for each other shows the same figure for both.
- **As a handler calls it:** through P/Invoke, asking `httpasm_cookies_count` first. .NET's container reads the clock
  itself and ours is told the time, so reading it is part of our figure.
- **Warm:** 1.5 s before a contender's first round, with `DOTNET_TC_CallCountingDelayMs=0`, so that .NET's code is the
  optimized one.
- **Allocated** is what an operation leaves on .NET's heap, whose collection the time includes.

## Running it

```sh
benchmarks/cookies/cookies.sh build                          # the program, the library, the rivals
benchmarks/cookies/cookies.sh run --markdown report.md       # 21 rounds of 40 ms: some seven minutes
benchmarks/cookies/cookies.sh run --only write --threads 4   # a part of it
```

The reports of record are in `benchmarks/results/`, `*-cookies.md`; what follows from them is in `docs/DESIGN.md`, section 7.
