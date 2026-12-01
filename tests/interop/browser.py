"""browser.py - one page load by a browser engine through Playwright, for tests/interop/run.sh
(docs/DESIGN.md M2 step 6e): Chromium (its network stack on BoringSSL) or Firefox (NSS) loads a
URL served by httpasm-serve - the test PKI's self-signed certificate taken (ignore_https_errors:
the handshake is what is under test, not the certificate's trust) - and prints the response's
status, the protocol the page names, and the page's text, for the runner to check.

Usage: browser.py chromium|firefox URL
Exit status: 0 when the page loaded with status 200; 1 otherwise (the error printed).
"""
import sys

from playwright.sync_api import sync_playwright


def main() -> int:
    """Loads the page once in a fresh headless browser and prints what came.

    Returns:
        The exit status: 0 for a 200 response, 1 for anything else (an error, another status).
    """
    if len(sys.argv) != 3 or sys.argv[1] not in ("chromium", "firefox"):
        print("usage: browser.py chromium|firefox URL", file=sys.stderr)
        return 2
    name, url = sys.argv[1], sys.argv[2]
    with sync_playwright() as p:
        browser = getattr(p, name).launch(headless=True)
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
