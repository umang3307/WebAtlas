"""Phase 6a: passive recon — technology fingerprinting and endpoint extraction."""

from __future__ import annotations

import httpx

from webatlas.recon.endpoints import extract_endpoints
from webatlas.recon.fingerprint import fingerprint


def techs(url, headers, html):
    return {(t.name, t.category): t for t in fingerprint(url, httpx.Headers(headers), html)}


# --------------------------------------------------------------------------- fingerprint

def test_server_and_language_from_headers_with_versions():
    t = techs("https://x.test/", [("server", "nginx/1.25.3"), ("x-powered-by", "PHP/8.2.1")], "<html></html>")
    assert t[("nginx", "server")].detail == "version 1.25.3"
    assert t[("PHP", "language")].detail == "version 8.2.1"

def test_cms_from_meta_generator():
    html = '<meta name="generator" content="WordPress 6.4.2">'
    names = {n for n, _ in techs("https://x.test/", [], html)}
    assert "WordPress" in names

def test_framework_from_cookie():
    t = techs("https://x.test/", [("set-cookie", "laravel_session=abc; path=/")], "<html></html>")
    assert ("Laravel", "framework") in t

def test_js_library_version_from_script():
    html = '<script src="/js/jquery-3.6.0.min.js"></script>'
    t = techs("https://x.test/", [], html)
    assert t[("jQuery", "js-library")].detail == "version 3.6.0"

def test_cloudflare_cdn_from_header():
    names = {n for n, _ in techs("https://x.test/", [("cf-ray", "abc-LHR")], "<html></html>")}
    assert "Cloudflare" in names

def test_clean_page_reports_nothing():
    assert techs("https://x.test/", [("content-type", "text/html")], "<html><body>hi</body></html>") == {}

def test_fingerprint_dedupes_same_tech():
    # PHP appears in both header and cookie; reported once.
    out = fingerprint("https://x.test/", httpx.Headers([("x-powered-by", "PHP/8"), ("set-cookie", "PHPSESSID=1")]),
                      "<html></html>")
    php = [t for t in out if t.name == "PHP"]
    assert len(php) == 1


# --------------------------------------------------------------------------- endpoints

def names(url, html):
    return [e.name for e in extract_endpoints(url, html)]

def test_extracts_api_paths_from_js_calls():
    html = '<script>fetch("/api/v2/users"); axios.get("/admin/settings");</script>'
    got = names("https://x.test/", html)
    assert "/api/v2/users" in got and "/admin/settings" in got

def test_drops_static_assets_and_documents():
    html = '<script>var a="/static/app.css"; var b="/files/report.pdf"; var c="/data/sheet.xlsx";</script>'
    assert names("https://x.test/", html) == []

def test_keeps_deep_paths_drops_shallow_marketing():
    html = '<a href="/about">a</a><script>x="/company/team/leadership"</script>'
    got = names("https://x.test/", html)
    assert "/company/team/leadership" in got
    assert "/about" not in got        # shallow and not api-ish

def test_absolute_same_host_kept_other_host_dropped():
    html = '<script>a="https://x.test/api/data/items"; b="https://evil.test/api/steal";</script>'
    got = names("https://x.test/", html)
    assert "/api/data/items" in got
    assert not any("evil" in g for g in got)

def test_endpoints_deduped():
    html = '<script>fetch("/api/users"); fetch("/api/users");</script>'
    assert names("https://x.test/", html).count("/api/users") == 1

def test_endpoint_cap():
    html = "<script>" + ";".join(f'fetch("/api/item/{i}/detail")' for i in range(200)) + "</script>"
    assert len(names("https://x.test/", html)) <= 100


def test_plain_navigation_links_are_not_endpoints():
    from webatlas.recon.endpoints import extract_endpoints
    html = ('<a href="/admissions/undergraduate">UG</a><a href="/about/contact">Contact</a>'
            '<a href="/api/v1/export">Export</a><form action="/portal/login.php"></form>'
            "<script>const r = '/app/settings/profile';</script>")
    names = {i.name for i in extract_endpoints("https://site.test/", html)}
    assert "/admissions/undergraduate" not in names and "/about/contact" not in names
    assert {"/api/v1/export", "/portal/login.php", "/app/settings/profile"} <= names
