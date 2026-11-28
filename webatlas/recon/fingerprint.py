"""Technology fingerprinting from a page's response headers and HTML.

A curated, conservative ruleset — it reports what it can actually see (a header, a cookie name, a
meta generator, a telltale path or global), so false positives stay low. Version strings are
captured when a header or meta tag exposes one, because an exposed version is itself useful recon.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from webatlas.recon import ReconItem

_BODY_LIMIT = 300_000

# Header-based rules: header name -> (regex, tech name, category). The first capture group, if any,
# becomes the version.
_HEADER_RULES = [
    ("server", re.compile(r"(?i)\bnginx(?:/([\d.]+))?"), "nginx", "server"),
    ("server", re.compile(r"(?i)\bapache(?:/([\d.]+))?"), "Apache", "server"),
    ("server", re.compile(r"(?i)\bmicrosoft-iis(?:/([\d.]+))?"), "IIS", "server"),
    ("server", re.compile(r"(?i)\bcloudflare"), "Cloudflare", "cdn"),
    ("server", re.compile(r"(?i)\bopenresty(?:/([\d.]+))?"), "OpenResty", "server"),
    ("server", re.compile(r"(?i)\bcaddy"), "Caddy", "server"),
    ("server", re.compile(r"(?i)\bgunicorn(?:/([\d.]+))?"), "Gunicorn", "server"),
    ("x-powered-by", re.compile(r"(?i)\bphp(?:/([\d.]+))?"), "PHP", "language"),
    ("x-powered-by", re.compile(r"(?i)\basp\.net"), "ASP.NET", "framework"),
    ("x-powered-by", re.compile(r"(?i)\bexpress"), "Express", "framework"),
    ("x-powered-by", re.compile(r"(?i)\bnext\.js"), "Next.js", "framework"),
    ("x-aspnet-version", re.compile(r"([\d.]+)"), "ASP.NET", "framework"),
    ("x-generator", re.compile(r"(?i)drupal(?:[\s/]([\d.]+))?"), "Drupal", "cms"),
    ("x-drupal-cache", re.compile(r".?"), "Drupal", "cms"),
    ("x-shopify-stage", re.compile(r".?"), "Shopify", "ecommerce"),
    ("via", re.compile(r"(?i)varnish"), "Varnish", "cdn"),
    ("x-served-by", re.compile(r"(?i)fastly|cache-"), "Fastly", "cdn"),
    ("cf-ray", re.compile(r".?"), "Cloudflare", "cdn"),
]

# Set-Cookie names that reveal a stack.
_COOKIE_RULES = [
    (re.compile(r"(?i)\bPHPSESSID\b"), "PHP", "language"),
    (re.compile(r"(?i)\blaravel_session\b"), "Laravel", "framework"),
    (re.compile(r"(?i)\bci_session\b"), "CodeIgniter", "framework"),
    (re.compile(r"(?i)\bcsrftoken\b"), "Django", "framework"),
    (re.compile(r"(?i)\bJSESSIONID\b"), "Java (servlet)", "language"),
    (re.compile(r"(?i)\bASP\.NET_SessionId\b"), "ASP.NET", "framework"),
    (re.compile(r"(?i)\b_shopify_"), "Shopify", "ecommerce"),
]

# HTML rules: regex over the (bounded) HTML -> (tech, category). First group, if any, is a version.
_HTML_RULES = [
    (re.compile(r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)'), None, "generator"),
    (re.compile(r"(?i)/wp-(?:content|includes)/"), "WordPress", "cms"),
    (re.compile(r"(?i)Drupal\.settings|/sites/(?:default|all)/"), "Drupal", "cms"),
    (re.compile(r"(?i)/media/jui/|Joomla!"), "Joomla", "cms"),
    (re.compile(r"(?i)__NEXT_DATA__"), "Next.js", "framework"),
    (re.compile(r"(?i)window\.__NUXT__"), "Nuxt.js", "framework"),
    (re.compile(r'(?i)ng-version=["\']([\d.]+)'), "Angular", "framework"),
    (re.compile(r"(?i)data-reactroot|react(?:-dom)?(?:\.production)?\.min\.js"), "React", "js-library"),
    (re.compile(r"(?i)\bvue(?:\.min)?\.js|data-v-[0-9a-f]{8}"), "Vue.js", "js-library"),
    (re.compile(r"(?i)jquery[.-]([\d.]+)(?:\.min)?\.js"), "jQuery", "js-library"),
    (re.compile(r"(?i)bootstrap(?:[.-]([\d.]+))?(?:\.min)?\.(?:js|css)"), "Bootstrap", "js-library"),
    (re.compile(r"(?i)www\.googletagmanager\.com/gtm\.js|gtag\("), "Google Tag Manager", "analytics"),
    (re.compile(r"(?i)google-analytics\.com/analytics\.js|ga\('create'"), "Google Analytics", "analytics"),
    (re.compile(r"(?i)cdn\.shopify\.com|Shopify\.theme"), "Shopify", "ecommerce"),
    (re.compile(r"(?i)woocommerce"), "WooCommerce", "ecommerce"),
    (re.compile(r"(?i)cdnjs\.cloudflare\.com"), "cdnjs", "cdn"),
]


def fingerprint(url: str, headers, html: str) -> list[ReconItem]:
    host = urlsplit(url).netloc
    found: dict[tuple[str, str], ReconItem] = {}

    def add(name: str, category: str, version: str = "", evidence: str = ""):
        if not name:
            return
        detail = f"version {version}" if version else ""
        if evidence and not detail:
            detail = evidence
        found.setdefault((name, category), ReconItem("tech", name, category, detail, host, url))

    for header, rx, name, category in _HEADER_RULES:
        value = headers.get(header)
        if value:
            m = rx.search(value)
            if m:
                add(name, category, m.group(1) if m.groups() else "", value[:80])

    try:
        cookies = headers.get_list("set-cookie")
    except AttributeError:
        raw = headers.get("set-cookie")
        cookies = [raw] if raw else []
    for cookie in cookies:
        for rx, name, category in _COOKIE_RULES:
            if rx.search(cookie):
                add(name, category, evidence=f"cookie {cookie.split('=', 1)[0].strip()}")

    body = html[:_BODY_LIMIT]
    for rx, name, category in _HTML_RULES:
        m = rx.search(body)
        if not m:
            continue
        if name is None:   # the <meta generator> rule: the capture IS the tech string
            gen = m.group(1).strip()
            add(gen.split("/")[0].split()[0] if gen else "", "cms", evidence=gen[:80])
        else:
            version = ""
            if m.groups() and m.group(1) and re.match(r"[\d.]+$", m.group(1)):
                version = m.group(1)
            add(name, category, version)
    return list(found.values())
