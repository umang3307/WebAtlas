"""The built-in demo site: every feature works against it, and it never touches the network."""

from __future__ import annotations

import time

import httpx

from webatlas.demo import DEMO_HOST, DEMO_URL, DemoSite, demo_resolver
from webatlas.web import create_app

FAST = {"per_host_delay": 0, "max_depth": 4, "max_pages": 200}


def _wait(client, scan_id, key=None, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        data = client.get(f"/api/scans/{scan_id}").get_json()
        state = data[key]["status"] if key else data["status"]
        # Wait for a finished state, not merely "not running": right after a job is started its
        # status can still read "none" until the worker thread records "running".
        if state in ("done", "stopped", "error"):
            return data
        time.sleep(0.05)
    raise AssertionError(f"{key or 'scan'} did not finish")


def test_demo_site_exercises_every_feature(tmp_path):
    site = DemoSite(latency=(0, 0))
    app = create_app(db_path=tmp_path / "d.db", transport=site.transport(), resolver=demo_resolver,
                     osint_transport=site.osint_transport(), demo_url=DEMO_URL)
    c = app.test_client()
    assert c.get("/api/info").get_json()["demo_url"] == DEMO_URL

    scan_id = c.post("/api/scans", json={"url": DEMO_URL, "settings": FAST}).get_json()["id"]
    data = _wait(c, scan_id)
    assert data["status"] == "done"
    assert data["summary"]["documents"] >= 25
    assert any(d["final_url"].endswith("download.php?id=17") for d in data["documents"])
    assert any(p["url"].endswith("/alumni/reunion-2026") for p in data["pages"])      # sitemap-only page
    assert any(i["kind"] == "robots" for i in data["issues"])                          # /staff-only/
    assert not any("unexpected" in (i.get("reason") or "") for i in data["issues"])
    rules = {s["rule"] for s in data["security"]}
    assert {"missing-csp", "directory-listing", "form-insecure-action", "server-version"} <= rules
    techs = {r["name"] for r in data["recon"] if r["kind"] == "tech"}
    assert {"WordPress", "Apache", "PHP"} <= techs

    c.post(f"/api/scans/{scan_id}/analyze", json={})
    data = _wait(c, scan_id, "analysis")
    finding_rules = {f["rule"] for f in data["findings"]}
    assert {"aws-access-key", "internal-path", "confidential-marker"} <= finding_rules

    c.post(f"/api/scans/{scan_id}/active", json={"confirm": True})
    data = _wait(c, scan_id, "active")
    active = {s["rule"] for s in data["security"] if s.get("source") == "active"}
    assert "exposed-git" in active

    c.post(f"/api/scans/{scan_id}/osint", json={})
    data = _wait(c, scan_id, "osint")
    assert any(r["kind"] == "subdomain" for r in data["recon"])


def test_demo_answers_only_its_own_hosts():
    site = DemoSite(latency=(0, 0))
    with httpx.Client(transport=httpx.MockTransport(site.respond)) as client:
        assert client.get(DEMO_URL).status_code == 200
        assert client.get("https://example.com/").status_code == 404
    assert asyncio_run(demo_resolver("anything.test")) == ["93.184.216.34"]   # no real DNS lookups
    assert DEMO_HOST.endswith(".example")   # a reserved TLD: can never be a real site


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)
