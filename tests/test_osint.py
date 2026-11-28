"""Phase 6b: OSINT recon — crt.sh subdomains and Wayback URLs, and the web job.

No real network: an httpx.MockTransport serves crt.sh / Wayback responses.
"""

from __future__ import annotations

import time

import httpx
import pytest

from webatlas.recon.osint import _registrable, fetch_subdomains, fetch_wayback
from webatlas.web import create_app


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


# --------------------------------------------------------------------------- unit: crt.sh

def test_subdomains_parsed_filtered_deduped():
    def h(req):
        return httpx.Response(200, json=[
            {"name_value": "www.acme.edu\n*.acme.edu"},
            {"name_value": "portal.acme.edu\nmail.acme.edu"},
            {"name_value": "portal.acme.edu"},          # duplicate
            {"name_value": "evil.com"},                 # other domain, dropped
            {"name_value": "acme.edu"},
        ])
    res = fetch_subdomains("https://www.acme.edu/", client(h))
    names = sorted(i.name for i in res.items)
    assert names == ["acme.edu", "mail.acme.edu", "portal.acme.edu", "www.acme.edu"]
    assert all(i.kind == "subdomain" for i in res.items)
    assert res.error == ""

def test_subdomains_http_error():
    res = fetch_subdomains("acme.edu", client(lambda r: httpx.Response(502, text="bad gateway")))
    assert res.items == [] and "502" in res.error

def test_subdomains_invalid_json():
    res = fetch_subdomains("acme.edu", client(lambda r: httpx.Response(200, text="not json")))
    assert res.items == [] and "invalid JSON" in res.error

def test_subdomains_connect_error():
    def boom(req):
        raise httpx.ConnectError("refused", request=req)
    res = fetch_subdomains("acme.edu", client(boom))
    assert res.items == [] and "unreachable" in res.error

def test_subdomains_limit():
    big = [{"name_value": f"s{i}.acme.edu"} for i in range(50)]
    res = fetch_subdomains("acme.edu", client(lambda r: httpx.Response(200, json=big)), limit=10)
    assert len(res.items) == 10


# --------------------------------------------------------------------------- unit: wayback

def test_wayback_parsed_deduped():
    def h(req):
        return httpx.Response(200, json=[["original"], ["http://acme.edu/a"], ["http://acme.edu/b"],
                                         ["http://acme.edu/a"]])
    res = fetch_wayback("acme.edu", client(h))
    assert [i.name for i in res.items] == ["http://acme.edu/a", "http://acme.edu/b"]
    assert all(i.kind == "wayback" for i in res.items)

def test_wayback_empty():
    res = fetch_wayback("acme.edu", client(lambda r: httpx.Response(200, json=[["original"]])))
    assert res.items == [] and res.error == ""

def test_wayback_http_error():
    res = fetch_wayback("acme.edu", client(lambda r: httpx.Response(503, text="x")))
    assert res.items == [] and "503" in res.error


# --------------------------------------------------------------------------- registrable

@pytest.mark.parametrize("raw,expected", [
    ("https://www.acme.edu/path", "acme.edu"),
    ("WWW.ACME.EDU", "acme.edu"),
    ("acme.edu:8080", "acme.edu"),
    ("http://sub.acme.edu", "sub.acme.edu"),
])
def test_registrable(raw, expected):
    assert _registrable(raw) == expected


# --------------------------------------------------------------------------- web job

def _osint_handler(req):
    if "crt.sh" in str(req.url):
        return httpx.Response(200, json=[{"name_value": "portal.acme.edu\nmail.acme.edu"}])
    return httpx.Response(200, json=[["original"], ["http://acme.edu/old/login"]])


@pytest.fixture
def app(tmp_path):
    return create_app(db_path=tmp_path / "o.db", allow_private=True,
                      osint_transport=httpx.MockTransport(_osint_handler))


def _seed(app):
    db = app.config["MANAGER"].db
    db.create_scan("s1", "http://acme.edu/", ["http://acme.edu/"], {}, "2026-11-29T00:00:00+00:00")
    db.set_status("s1", status="done")
    return db


def _wait(c, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        s = c.get("/api/scans/s1").get_json()["osint"]
        if s["status"] in ("done", "error"):
            return s
        time.sleep(0.05)
    raise AssertionError("osint did not finish")


def test_osint_job_stores_recon(app):
    _seed(app)
    c = app.test_client()
    assert c.post("/api/scans/s1/osint", json={}).status_code == 200
    assert _wait(c)["status"] == "done"
    snap = c.get("/api/scans/s1").get_json()
    kinds = {r["kind"] for r in snap["recon"]}
    assert "subdomain" in kinds and "wayback" in kinds
    assert snap["recon_counts"]["subdomain"] == 2


def test_osint_unknown_scan_404(app):
    assert app.test_client().post("/api/scans/nope/osint", json={}).status_code == 404


def test_osint_rerun_replaces(app):
    _seed(app)
    c = app.test_client()
    c.post("/api/scans/s1/osint", json={})
    _wait(c)
    c.post("/api/scans/s1/osint", json={})
    _wait(c)
    snap = c.get("/api/scans/s1").get_json()
    # Re-running clears the old subdomain/wayback rows first, so counts don't double.
    assert snap["recon_counts"]["subdomain"] == 2


def test_stop_osint_when_none_running_409(app):
    _seed(app)
    assert app.test_client().post("/api/scans/s1/osint/stop", json={}).status_code == 409
