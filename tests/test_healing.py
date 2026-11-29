"""Phase 8: self-healing — diagnosing a nearly-empty crawl."""

from __future__ import annotations

import asyncio

import httpx

from webatlas.config import CrawlConfig
from webatlas.crawler import Crawler
from webatlas.healing import diagnose
from webatlas.models import CrawlResult

CFG = CrawlConfig()


def result(**kw) -> CrawlResult:
    r = CrawlResult(seeds=["http://t.test/"], started_at="2026-11-29T00:00:00Z")
    for k, v in kw.items():
        setattr(r, k, v)
    return r


# --------------------------------------------------------------------------- unit

def test_healthy_crawl_has_no_diagnosis():
    assert diagnose(result(pages_count=25, documents_count=4), CFG) is None

def test_one_page_with_documents_is_fine():
    assert diagnose(result(pages_count=1, documents_count=3), CFG) is None

def test_robots_blocked():
    d = diagnose(result(pages_count=0, seed_error="blocked by robots.txt"), CFG)
    assert d["reason"] == "robots-blocked" and "robots.txt" in d["suggestion"]

def test_seed_http_error():
    d = diagnose(result(pages_count=0, seed_error="HTTP 404"), CFG)
    assert d["reason"] == "seed-error" and "404" in d["detail"]

def test_seed_unreachable():
    d = diagnose(result(pages_count=0, seed_error="connection refused"), CFG)
    assert d["reason"] == "seed-unreachable"

def test_js_heavy():
    d = diagnose(result(pages_count=1, seed_status=200, seed_links=0, seed_rendered=False), CFG)
    assert d["reason"] == "js-heavy" and "JavaScript" in d["detail"]

def test_single_page_after_render():
    d = diagnose(result(pages_count=1, seed_links=0, seed_rendered=True), CFG)
    assert d["reason"] == "single-page"

def test_off_scope_links():
    d = diagnose(result(pages_count=1, seed_links=8, seed_inscope_links=0), CFG)
    assert d["reason"] == "off-scope" and "8 links" in d["detail"]

def test_shallow():
    d = diagnose(result(pages_count=1, seed_links=5, seed_inscope_links=5), CFG)
    assert d["reason"] == "shallow"

def test_empty_no_signals():
    d = diagnose(result(pages_count=0), CFG)
    assert d["reason"] == "empty"


# --------------------------------------------------------------------------- integration

H = {"content-type": "text/html"}


def _crawl(handler, **cfg):
    c = CrawlConfig(allow_private_networks=True, per_host_delay=0, **cfg)
    return asyncio.run(Crawler(c, transport=httpx.MockTransport(handler)).crawl(["http://t.test/"]))


def test_crawler_sets_diagnosis_on_empty_js_site():
    r = _crawl(lambda q: httpx.Response(200, text="<html><body><div id=app></div></body></html>", headers=H))
    assert r.diagnosis and r.diagnosis["reason"] == "js-heavy"

def test_crawler_no_diagnosis_on_healthy_site():
    def site(q):
        if q.url.path == "/":
            return httpx.Response(200, text='<html><a href="/a">a</a><a href="/b">b</a></html>', headers=H)
        return httpx.Response(200, text='<html><a href="/">home</a></html>', headers=H)
    r = _crawl(site)
    assert r.pages_count >= 2 and r.diagnosis is None

def test_crawler_diagnoses_seed_http_error():
    def site(q):
        if q.url.path == "/robots.txt":
            return httpx.Response(200, text="")        # allow; only the seed page errors
        return httpx.Response(500, text="boom", headers=H)
    r = _crawl(site)
    assert r.diagnosis and r.diagnosis["reason"] == "seed-error"

def test_self_heal_can_be_disabled():
    r = _crawl(lambda q: httpx.Response(200, text="<html><body>x</body></html>", headers=H), self_heal=False)
    assert r.diagnosis is None


def test_diagnosis_persisted_and_in_snapshot(tmp_path):
    import time

    from webatlas.web import create_app
    app = create_app(db_path=tmp_path / "d.db", allow_private=True,
                     transport=httpx.MockTransport(
                         lambda q: httpx.Response(200, text="<html><body><div id=app></div></body></html>", headers=H)))
    c = app.test_client()
    sid = c.post("/api/scans", json={"url": "http://t.test/"}).get_json()["id"]
    end = time.time() + 10
    while time.time() < end:
        snap = c.get(f"/api/scans/{sid}").get_json()
        if snap["status"] in ("done", "stopped", "error"):
            break
        time.sleep(0.05)
    assert snap["diagnosis"] and snap["diagnosis"]["reason"] == "js-heavy"
