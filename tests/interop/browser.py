"""browser.py - one page load by a browser engine through Playwright, for tests/interop/run.sh
(docs/DESIGN.md M2 step 6e): Chromium (its network stack on BoringSSL) or Firefox (NSS) loads a
URL served by httpasm-serve - the test PKI's self-signed certificate taken (ignore_https_errors:
the handshake is what is under test, not the certificate's trust) - and prints the response's
status, the protocol the page names, and the page's text, for the runner to check.

Usage: browser.py chromium|firefox URL [tls12]
  tls12 (M3 step 10c): the browser held to TLS 1.2 - Firefox through its preference
  security.tls.version.max = 3 (TLS 1.2; 4, TLS 1.3, is its default). Chromium has no such switch
  (its --ssl-version-max is gone: Playwright 1.56's Chromium given it spoke TLS 1.3, 2026-12-05),
  so tls12 with chromium is refused (exit 2) rather than passing on a TLS 1.3 load: its TLS 1.2
  cases hold the server to TLS 1.2 instead (httpasm-serve --versions 1.2).
Exit status: 0 when the page loaded with status 200; 1 otherwise (the error printed); 2 for a
usage error.
"""
import sys

from playwright.sync_api import sync_playwright


def main() -> int:
    """Loads the page once in a fresh headless browser and prints what came.

    Returns:
        The exit status: 0 for a 200 response, 1 for anything else (an error, another status),
        2 for arguments that are not a browser, a URL and at most the word tls12 - or tls12 asked
        of Chromium, which cannot be held to TLS 1.2.
    """
    arguments = sys.argv[1:]
    if len(arguments) not in (2, 3) or arguments[0] not in ("chromium", "firefox") \
            or (len(arguments) == 3 and arguments[2] != "tls12"):
        print("usage: browser.py chromium|firefox URL [tls12]", file=sys.stderr)
        return 2
    name, url = arguments[0], arguments[1]
    tls12 = len(arguments) == 3
    if tls12 and name == "chromium":
        # (refused, not ignored: a case asking for TLS 1.2 must not pass on TLS 1.3)
        print("browser.py: Chromium cannot be held to TLS 1.2 (no switch); hold the server to it instead",
              file=sys.stderr)
        return 2
    with sync_playwright() as p:
        launch = {"headless": True}
        if tls12:
            # Firefox's highest version: 3 is TLS 1.2 (its minimum stays its default, 3 as well)
            launch["firefox_user_prefs"] = {"security.tls.version.max": 3}
        browser = getattr(p, name).launch(**launch)
        try:
            # a fresh context per run: no cache, no stored session - every load a full handshake
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            response = page.goto(url, wait_until="load", timeout=30_000)
            status = response.status if response is not None else 0
            print(f"status={status}")
            print(page.inner_text("body"))
            return 0 if status == 200 else 1
        except Exception as error:  # the runner reads the error from the log
            print(f"error={error}")
            return 1
        finally:
            browser.close()


if __name__ == "__main__":
    sys.exit(main())
