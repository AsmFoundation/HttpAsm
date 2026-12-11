"""browser_h3.py - the browsers' engines over HTTP/3 through Playwright, for tests/interop/run.sh (docs/DESIGN.md M4
step 12d): Chromium - its own network stack's QUIC and HTTP/3 (Google's QUICHE) on BoringSSL - and Firefox - neqo,
Mozilla's QUIC and HTTP/3, on NSS - against httpasm-serve --h3 on, each verifying the server's chain against the test
CA as it would any site's.

No certificate error is ignored here, and none could be: neither engine's QUIC takes Playwright's ignore_https_errors
(2026-12-11: Chromium closed its QUIC handshake itself with "certificate unknown" - ERR_CERT_AUTHORITY_INVALID in its
net log - and Firefox its HTTP/3 session with SEC_ERROR_UNKNOWN_ISSUER, while both took the same chain over TCP). So
the runner gives each engine an NSS database trusting the test CA (tests/interop/run.sh's nss_trusting): Chromium
reads HOME/.pki/nssdb - its HOME is set to NSS-DIR - and Firefox its profile's cert9.db - its profile is NSS-DIR.

How each reaches HTTP/3:
  chromium  --origin-to-force-quic-on=127.0.0.1:PORT: QUIC from the first request. Chromium takes HTTP/3 from an
            Alt-Svc only for a chain under a root it ships (its net log's is_issued_by_known_root), never under a
            local CA; the switch lifts that for its origin alone. The URL names 127.0.0.1, the server's family: for
            "localhost" Chromium sent its QUIC to ::1 alone, where httpasm-serve does not listen (the write refused,
            ERR_QUIC_HANDSHAKE_FAILED - 2026-12-11).
  firefox   as a browser meets HTTP/3: the first load goes over HTTP/2 and carries the server's Alt-Svc: h3=":PORT";
            Firefox validates the alternative in the background, and a later load goes over HTTP/3 (loads a second
            apart, 10 at most). Two preferences: network.http.http3.enable (its default, stated so a changed default
            cannot pass as our failure) and network.http.http3.disable_when_third_party_roots_found off - on, Firefox's
            default, any root the user added (the test CA) turns its HTTP/3 off altogether: every load stayed on
            HTTP/2 (2026-12-11).

The cases - each printed "case browsers: ENGINE over HTTP/3 - WHAT ok" or "... fail WHY", which the runner reads:
  altsvc    (Firefox) the first load over HTTP/2, a later one over HTTP/3: the server's advertisement, taken as a
            browser takes it
  page      the page over HTTP/3, the chain verified: the server says so ("HTTP/3 over TLS 1.3" - the request came on
            its HTTP/3) and so does the browser (the navigation's nextHopProtocol, "h3")
  download  1,000,000 octets (GET /bytes/1000000), every one 'x', over HTTP/3 (the resource's nextHopProtocol)
  upload    a 300,000-octet POST to /echo - every octet value, no run - echoed back whole, over HTTP/3
  parallel  200 requests at once (GET /bytes/N, each N its own so each has its own timing entry), every answer whole
            and over HTTP/3: past the 128 bidirectional streams httpasm-serve allows at a time, so the rest wait for
            the MAX_STREAMS its answers' ends bring, and the engine's QPACK encoder repeats every field 200 times
Every fetch is cache: 'no-store'; each case's details (the page, the protocol, the sizes) follow its line.

Usage: browser_h3.py chromium|firefox PORT NSS-DIR
Exit status: 0 when every case passed; 1 when one failed or the browser could not start; 2 for a usage error.
"""
import os
import sys
import time

from playwright.sync_api import sync_playwright

# The fetches' scripts, run in the page (each one async function expression of one argument: page.evaluate takes a
# single expression, so the helper is declared inside each). Each returns what the case judges, the protocol from the
# resource's PerformanceResourceTiming: its entry is queued when the response ends, which can trail the body's
# promise, so entry() waits up to 2 s for it.
ENTRY = """
  async function entry(path) {
    const name = new URL(path, location.href).href;
    for (let i = 0; i < 200; i++) {
      const found = performance.getEntriesByName(name);
      if (found.length > 0) return found[found.length - 1];
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    return null;
  }
"""

DOWNLOAD = """
async (path) => {""" + ENTRY + """
  const response = await fetch(path, {cache: 'no-store'});
  const octets = new Uint8Array(await response.arrayBuffer());
  let wrong = -1;
  for (let i = 0; i < octets.length; i++) if (octets[i] !== 0x78) { wrong = i; break; }
  const e = await entry(path);
  return {status: response.status, length: octets.length, wrong, protocol: e ? e.nextHopProtocol : null};
}
"""

UPLOAD = """
async (size) => {""" + ENTRY + """
  const body = new Uint8Array(size);
  for (let i = 0; i < size; i++) body[i] = (i * 131 + 7) & 0xff;
  const response = await fetch('/echo', {method: 'POST', body, cache: 'no-store'});
  const echoed = new Uint8Array(await response.arrayBuffer());
  let wrong = echoed.length === size ? -1 : Math.min(echoed.length, size);
  for (let i = 0; wrong < 0 && i < size; i++) if (echoed[i] !== body[i]) wrong = i;
  const e = await entry('/echo');
  return {status: response.status, length: echoed.length, wrong, protocol: e ? e.nextHopProtocol : null};
}
"""

PARALLEL = """
async (count) => {""" + ENTRY + """
  performance.setResourceTimingBufferSize(4 * count);
  const paths = Array.from({length: count}, (_, i) => '/bytes/' + (100 * (i + 1) + i));
  const answers = await Promise.all(paths.map(async (path) => {
    const response = await fetch(path, {cache: 'no-store'});
    const octets = new Uint8Array(await response.arrayBuffer());
    return {path, status: response.status, length: octets.length, all_x: octets.every(o => o === 0x78)};
  }));
  const results = [];
  for (const a of answers) {
    const e = await entry(a.path);
    results.push({...a, protocol: e ? e.nextHopProtocol : null});
  }
  return results;
}
"""


def verdict(name: str, ok: bool, why: str) -> bool:
    """Prints one case's line, as the runner reads it.

    Args:
        name: the case's full name ("browsers: chromium over HTTP/3 - ...").
        ok: whether it passed.
        why: what failed (printed only on a failure; the runner shows it beside the case).

    Returns:
        ok, so a caller can fold the verdicts into the exit status.
    """
    print(f"case {name} ok" if ok else f"case {name} fail {why}", flush=True)
    return ok


def load(context, url: str):
    """Loads url in a new page of context and reads what the page and the browser say of it.

    Args:
        context: the Playwright browser context (one network state: Firefox's Alt-Svc cache lives in it).
        url: the page's URL.

    Returns:
        (page, status, text, protocol): the page, left open for the fetch cases; the response's status (0 when the
        load failed); the page's text (the error's when it failed); the navigation's nextHopProtocol (None when it
        failed).
    """
    page = context.new_page()
    try:
        response = page.goto(url, wait_until="load", timeout=30_000)
        status = response.status if response is not None else 0
        text = page.inner_text("body").replace("\n", " ").strip()
        protocol = page.evaluate(
            "() => { const e = performance.getEntriesByType('navigation')[0]; return e ? e.nextHopProtocol : null; }")
        return page, status, text, protocol
    except Exception as error:  # the case says what went wrong
        return page, 0, f"error: {error}".replace("\n", " "), None


def fetch_cases(page, prefix: str) -> bool:
    """Runs the download, upload and parallel cases in a page that came over HTTP/3.

    Args:
        page: the page (its origin the server's: the fetches are same-origin, so their timing names the protocol).
        prefix: the cases' name prefix ("browsers: ENGINE over HTTP/3").

    Returns:
        True when all three passed.
    """
    ok = True
    try:
        d = page.evaluate(DOWNLOAD, "/bytes/1000000")
        print(f"  download: {d}")
        ok &= verdict(f"{prefix} - 1,000,000 octets downloaded, every one", d["status"] == 200
                      and d["length"] == 1_000_000 and d["wrong"] == -1 and d["protocol"] == "h3", str(d))
    except Exception as error:
        ok &= verdict(f"{prefix} - 1,000,000 octets downloaded, every one", False, str(error).replace("\n", " "))
    try:
        u = page.evaluate(UPLOAD, 300_000)
        print(f"  upload: {u}")
        ok &= verdict(f"{prefix} - a 300,000-octet POST echoed whole", u["status"] == 200 and u["length"] == 300_000
                      and u["wrong"] == -1 and u["protocol"] == "h3", str(u))
    except Exception as error:
        ok &= verdict(f"{prefix} - a 300,000-octet POST echoed whole", False, str(error).replace("\n", " "))
    try:
        results = page.evaluate(PARALLEL, 200)
        wrong = [r for r in results if r["status"] != 200 or not r["all_x"]
                 or r["length"] != int(r["path"].rsplit("/", 1)[1]) or r["protocol"] != "h3"]
        protocols = sorted({str(r["protocol"]) for r in results})
        print(f"  parallel: {len(results)} answers, protocols {protocols}, {len(wrong)} wrong")
        ok &= verdict(f"{prefix} - 200 requests at once, past the 128 streams allowed at a time, every answer whole",
                      len(results) == 200 and not wrong, f"{len(wrong)} wrong, the first: {wrong[:1]}")
    except Exception as error:
        ok &= verdict(f"{prefix} - 200 requests at once, past the 128 streams allowed at a time, every answer whole",
                      False, str(error).replace("\n", " "))
    return ok


def chromium(p, port: int, nss_dir: str) -> bool:
    """Chromium's cases: QUIC forced on the server's origin, the NSS database under its HOME.

    Args:
        p: the Playwright instance.
        port: httpasm-serve's port (TCP and UDP alike).
        nss_dir: Chromium's HOME (its .pki/nssdb trusts the test CA).

    Returns:
        True when every case passed.
    """
    prefix = "browsers: chromium over HTTP/3"
    origin = f"127.0.0.1:{port}"
    browser = p.chromium.launch(headless=True, env=dict(os.environ, HOME=nss_dir),
                                args=["--enable-quic", f"--origin-to-force-quic-on={origin}"])
    try:
        context = browser.new_context()
        page, status, text, protocol = load(context, f"https://{origin}/")
        print(f"  page: status={status} protocol={protocol} {text}")
        ok = verdict(f"{prefix} - the page, the chain verified", status == 200 and "HTTP/3 over TLS 1.3" in text
                     and protocol == "h3", f"status {status}, protocol {protocol}: {text[:200]}")
        if not ok:
            return False
        return fetch_cases(page, prefix)
    finally:
        browser.close()


def firefox(p, port: int, nss_dir: str) -> bool:
    """Firefox's cases: HTTP/3 learned from the first load's Alt-Svc, the NSS database its profile's.

    Args:
        p: the Playwright instance.
        port: httpasm-serve's port (TCP and UDP alike).
        nss_dir: Firefox's profile (its cert9.db trusts the test CA).

    Returns:
        True when every case passed.
    """
    prefix = "browsers: firefox over HTTP/3"
    url = f"https://localhost:{port}/"
    context = p.firefox.launch_persistent_context(
        nss_dir, headless=True,
        firefox_user_prefs={"network.http.http3.enable": True,
                            "network.http.http3.disable_when_third_party_roots_found": False})
    try:
        page, status, text, protocol = load(context, url)
        print(f"  load 1: status={status} protocol={protocol} {text}")
        first = status == 200 and "HTTP/2 over TLS 1.3" in text
        loads = 1
        # the alternative is validated in the background: later loads, a second apart, until one comes over HTTP/3
        while not ("HTTP/3 over TLS 1.3" in text and status == 200) and loads < 10:
            page.close()
            time.sleep(1)
            page, status, text, protocol = load(context, url)
            loads += 1
            print(f"  load {loads}: status={status} protocol={protocol} {text}")
        ok = verdict(f"{prefix} - learned from the first load's Alt-Svc (that load over HTTP/2)",
                     first and "HTTP/3 over TLS 1.3" in text,
                     f"the first load over HTTP/2: {first}; after {loads} loads: {text[:200]}")
        ok &= verdict(f"{prefix} - the page, the chain verified", status == 200 and "HTTP/3 over TLS 1.3" in text
                      and protocol == "h3", f"status {status}, protocol {protocol}: {text[:200]}")
        if not ok:
            return False
        return fetch_cases(page, prefix)
    finally:
        context.close()


def main() -> int:
    """Runs one engine's cases.

    Returns:
        0 when every case passed, 1 when one failed or the engine could not start (its error printed as a failed
        case), 2 for arguments that are not an engine, a port and a directory.
    """
    arguments = sys.argv[1:]
    if len(arguments) != 3 or arguments[0] not in ("chromium", "firefox") or not arguments[1].isdigit():
        print("usage: browser_h3.py chromium|firefox PORT NSS-DIR", file=sys.stderr)
        return 2
    name, port, nss_dir = arguments[0], int(arguments[1]), arguments[2]
    with sync_playwright() as p:
        try:
            ok = chromium(p, port, nss_dir) if name == "chromium" else firefox(p, port, nss_dir)
        except Exception as error:  # a browser that does not start fails its run, visibly
            ok = verdict(f"browsers: {name} over HTTP/3 - the browser ran", False, str(error).replace("\n", " "))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
