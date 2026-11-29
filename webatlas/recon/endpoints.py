"""Extract endpoint/URL paths from a page's HTML and inline scripts.

Surfaces the API and route surface a site exposes in its markup and inline JavaScript — useful recon
without any extra requests. It is deliberately conservative: it keeps path-like and api-like strings
and drops static assets and obvious noise, so the list stays signal-rich.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from webatlas.recon import ReconItem

_BODY_LIMIT = 400_000
MAX_ENDPOINTS_PER_PAGE = 100

# Quoted strings that look like a path ("/a/b") or an api call. Captures the path.
_QUOTED_PATH = re.compile(r"""["'`](/(?:[A-Za-z0-9_\-./]|%[0-9A-Fa-f]{2}){1,180})["'`]""")
# fetch("...") / axios.get("...") / url: "..." style, absolute or relative.
_CALL = re.compile(
    r"""(?i)(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete|patch)|url\s*[:=])"""
    r"""\s*\(?\s*["'`]([^"'`\s]{2,200})["'`]""")
# Quoted absolute http(s) URLs (we keep only same-host ones, as paths).
_ABS_URL = re.compile(r"""["'`](https?://[^"'`\s]{4,300})["'`]""")

# Drop these: static assets and framework noise.
# Static assets and downloadable documents (the latter already appear in the Documents tab) are
# dropped, so the endpoint list stays focused on routes and API surface.
_ASSET = re.compile(r"(?i)\.(?:css|js|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|mp4|webm|mp3|"
                    r"pdf|zip|gz|tar|docx?|xlsx?|pptx?|odt|ods|odp|csv|rtf|txt|xml|rss)(?:\?|$)")
_NOISE = re.compile(r"(?i)^/(?:$|#|wp-content/|wp-includes/|static/|assets/|_next/static/|cdn-cgi/)")
_API_HINT = re.compile(r"(?i)/(?:api|v\d+|graphql|rest|ajax|rpc|admin|login|logout|auth|oauth|token|"
                       r"upload|download|export|user|users|account|search|webhook|callback|internal)\b")


# A quoted path that is the value of an href attribute is ordinary navigation — a page the crawl
# already maps — so it only counts as an endpoint when it looks like API/app surface.
_HREF_BEFORE = re.compile(r"(?i)\bhref\s*=\s*$")


def _clean(path: str) -> str:
    return path.split("#", 1)[0].rstrip()


def extract_endpoints(url: str, html: str) -> list[ReconItem]:
    host = urlsplit(url).netloc
    body = html[:_BODY_LIMIT]
    seen: set[str] = set()
    out: list[ReconItem] = []

    def consider(path: str, via: str, nav_link: bool = False):
        path = _clean(path)
        if not path or len(path) < 2 or path in seen:
            return
        # Keep absolute-same-host and root-relative paths; skip other hosts and junk.
        if path.startswith(("http://", "https://")):
            sp = urlsplit(path)
            if sp.netloc and sp.netloc != host:
                return
            path = sp.path or "/"
            path = _clean(path)
            if path in seen or len(path) < 2:
                return
        elif not path.startswith("/"):
            return
        if _ASSET.search(path) or _NOISE.match(path):
            return
        # Keep it if it looks api-ish OR has some depth (more than a top-level marketing page).
        # Plain navigation links must look api-ish: depth alone just means "a sub-page".
        if not _API_HINT.search(path) and (nav_link or path.count("/") < 2):
            return
        seen.add(path)
        out.append(ReconItem("endpoint", path, "", via, host, url))

    for m in _CALL.finditer(body):
        consider(m.group(1), "js call")
        if len(out) >= MAX_ENDPOINTS_PER_PAGE:
            return out
    for m in _ABS_URL.finditer(body):
        consider(m.group(1), "url", nav_link=bool(_HREF_BEFORE.search(body, max(0, m.start() - 16), m.start())))
        if len(out) >= MAX_ENDPOINTS_PER_PAGE:
            return out
    for m in _QUOTED_PATH.finditer(body):
        consider(m.group(1), "path", nav_link=bool(_HREF_BEFORE.search(body, max(0, m.start() - 16), m.start())))
        if len(out) >= MAX_ENDPOINTS_PER_PAGE:
            break
    return out
