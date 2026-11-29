"""Self-healing: diagnose a crawl that came back nearly empty and say what to do about it.

When a crawl finds almost nothing, the cause is usually one of a handful of things — a bad start
URL, a site that blocks crawlers, a JavaScript-rendered page with no links in its HTML, or links
that all point off-scope. This reads the signals the crawler recorded about the seed page and
returns a plain-language reason and a concrete suggestion.

The crawler already self-heals one case on its own: if a page has too few links it re-fetches it
with a real browser (when rendering is available). This covers the cases that are left.
"""

from __future__ import annotations

NEARLY_EMPTY_PAGES = 1   # at most this many pages, and no documents, counts as "nearly empty"


def diagnose(result, config) -> dict | None:
    """Return {reason, detail, suggestion} if the crawl came back nearly empty, else None."""
    if result.pages_count > NEARLY_EMPTY_PAGES or result.documents_count > 0:
        return None

    error = (result.seed_error or "").strip()
    if error:
        low = error.lower()
        if "robots" in low:
            return _d("robots-blocked",
                      "The site's robots.txt disallows crawling the start URL.",
                      "If you own or are authorised to test this site, turn off robots.txt "
                      "compliance (Respect robots.txt) and run the scan again.")
        if low.startswith("http "):
            return _d("seed-error", f"The start URL returned {error}.",
                      "Check the address. Try the https:// version, the www (or non-www) variant, "
                      "or a specific page you know exists.")
        return _d("seed-unreachable", f"The start URL could not be fetched: {error}.",
                  "Check the address is correct and the site is reachable. If it's internal or on "
                  "localhost, enable private-network scanning.")

    if result.pages_count == 0:
        return _d("empty", "No pages were crawled from the start URL.",
                  "Check the start URL points at an HTML page.")

    # The seed was crawled but nothing else turned up.
    if result.seed_links == 0:
        if not result.seed_rendered:
            return _d("js-heavy",
                      "The start page has no links in its HTML — it likely builds its content with "
                      "JavaScript.",
                      "Enable JavaScript rendering (if available) so the page is loaded in a real "
                      "browser before its links are read.")
        return _d("single-page",
                  "The start page links nowhere, even after rendering it in a browser.",
                  "It may be a genuine single-page site. Try a different start URL, or a sitemap.")

    if result.seed_inscope_links == 0:
        return _d("off-scope",
                  f"The start page has {result.seed_links} links, but all point off-site.",
                  "Add the other domain as a start URL, or enable subdomains / off-site documents "
                  "if that's where the content lives.")

    return _d("shallow",
              f"The start page has {result.seed_inscope_links} in-scope links, but the crawl still "
              "came back nearly empty.",
              "Raise the page or depth limit, or check whether the links lead to non-HTML content.")


def _d(reason: str, detail: str, suggestion: str) -> dict:
    return {"reason": reason, "detail": detail, "suggestion": suggestion}
