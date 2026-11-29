"""Command-line interface.

    webatlas crawl https://www.example.edu --depth 2 --max-pages 200 --out results.json
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from pathlib import Path

import typer
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from webatlas import __version__
from webatlas.config import CrawlConfig
from webatlas.crawler import Crawler
from webatlas.safety import UnsafeTargetError

app = typer.Typer(add_completion=False, help="WebAtlas: map every public document on a website.")
console = Console()


@app.callback()
def main() -> None:
    """WebAtlas command-line tool."""


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"WebAtlas {__version__}")


@app.command()
def crawl(
    url: list[str] = typer.Argument(..., help="One or more start URLs on the same site."),
    depth: int = typer.Option(2, "--depth", "-d", help="Link hops to follow from the start URLs."),
    max_pages: int = typer.Option(100, "--max-pages", "-n", help="Maximum HTML pages to fetch (0 = no limit)."),
    concurrency: int = typer.Option(4, "--concurrency", "-c", help="Requests in flight at once."),
    delay: float = typer.Option(0.5, "--delay", help="Minimum seconds between requests to one host."),
    sitemap: bool = typer.Option(True, "--sitemap/--no-sitemap", help="Read sitemap.xml."),
    subdomains: bool = typer.Option(True, "--subdomains/--no-subdomains", help="Include subdomains."),
    offsite_documents: bool = typer.Option(True, "--offsite-documents/--no-offsite-documents",
        help="Keep documents hosted elsewhere (e.g. a CDN) when an in-scope page links to them."),
    robots: bool = typer.Option(True, "--robots/--no-robots",
        help="Respect robots.txt. Turn off only for sites you own or are authorised to test."),
    passive: bool = typer.Option(True, "--passive/--no-passive",
        help="Passive security checks on each crawled page (no extra requests)."),
    recon: bool = typer.Option(True, "--recon/--no-recon",
        help="Fingerprint technologies and extract endpoint paths from crawled pages."),
    diagnose: bool = typer.Option(True, "--diagnose/--no-diagnose",
        help="Explain a crawl that comes back nearly empty, with a suggested fix."),
    download: bool = typer.Option(False, "--download", help="Download documents to hash and dedupe them."),
    render: bool = typer.Option(False, "--render", help="Use a headless browser for JavaScript-only pages."),
    max_time: float = typer.Option(0, "--max-time", help="Stop after N seconds, keep results (0 = no limit)."),
    doc_checks: int = typer.Option(1000, "--doc-checks", help="Documents to confirm with a request (0 = no limit)."),
    unlimited: bool = typer.Option(False, "--unlimited", help="Lift depth, page, time and confirmation limits."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write full results to this JSON file."),
    analyze: bool = typer.Option(False, "--analyze", help="Download the documents found and flag what they leak."),
    classify: bool = typer.Option(False, "--classify",
        help="Label each analysed document with an AI category and summary (needs a model; implies --analyze)."),
    osint: bool = typer.Option(False, "--osint",
        help="Look up subdomains (crt.sh) and archived URLs (Wayback) — queries external public services."),
    active: bool = typer.Option(False, "--active",
        help="Actively probe for sensitive paths (.git/.env/backups). Intrusive; needs --i-own-this-target."),
    i_own_this_target: bool = typer.Option(False, "--i-own-this-target",
        help="Confirm you own or are authorised to test the target. Required for --active."),
    allow_private: bool = typer.Option(False, "--allow-private", help="Allow localhost/private IPs (testing)."),
) -> None:
    """Crawl a site and list every document it links to."""
    no_limit = lambda n: None if unlimited or n <= 0 else n  # noqa: E731
    config = CrawlConfig(
        max_depth=None if unlimited else depth, max_pages=no_limit(max_pages),
        max_duration=no_limit(max_time), max_doc_checks=no_limit(doc_checks),
        concurrency=concurrency, per_host_delay=delay,
        use_sitemaps=sitemap, include_subdomains=subdomains, download_documents=download,
        include_offsite_documents=offsite_documents, respect_robots=robots, passive_scan=passive,
        recon=recon, self_heal=diagnose, render_js=render, allow_private_networks=allow_private,
    )
    if not robots:
        console.print("[yellow]Ignoring robots.txt — only do this on a site you own or may test.[/yellow]")
    lifted = [name for name, value in (("depth", config.max_depth), ("pages", config.max_pages),
                                       ("time", config.max_duration)) if value is None]
    if lifted:
        console.print(f"[yellow]No {', '.join(lifted)} limit: on a large site this can run for hours. "
                      "Press Ctrl+C to stop; results found so far are kept.[/yellow]")

    progress = Progress(
        TextColumn("[bold cyan]{task.description}"), BarColumn(), MofNCompleteColumn(),
        TextColumn("docs: [green]{task.fields[docs]}"), TimeElapsedColumn(),
        console=console, transient=True,
    )
    task = progress.add_task("Crawling", total=config.max_pages, docs=0)   # None = open-ended bar

    def on_event(event: dict) -> None:
        kind = event["type"]
        if kind == "page":
            progress.update(task, completed=event["pages_done"])
        elif kind == "document":
            progress.update(task, docs=event["documents_done"])
        elif kind == "info":
            progress.console.print(f"[dim]{event['message']}[/dim]")

    crawler = Crawler(config, on_event=on_event)
    try:
        with progress:
            result = _run_stoppable(crawler, url)
    except (UnsafeTargetError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    _print_summary(result)
    if result.diagnosis:
        d = result.diagnosis
        console.print(f"\n[yellow]⚠ This crawl came back nearly empty.[/yellow] {d['detail']}")
        console.print(f"  [bold]Suggestion:[/bold] {d['suggestion']}")
    if config.passive_scan and result.security:
        _print_security(result.security)
    if config.recon and result.recon:
        _print_recon(result.recon)
    # OSINT and active probing work on one site: the first start URL (all seeds share a site).
    osint_items = _osint(url[0]) if osint else []
    active_finds = _active(url[0], config, i_own_this_target) if active else []
    analyze = analyze or classify     # classification is built on the analysis pass
    findings, texts = _analyze(result, config, want_text=classify) if analyze and result.documents else ([], {})
    if analyze:
        _print_findings(findings)
    classifications = _classify(texts) if classify and texts else []
    if out:
        payload = result.to_dict()
        if analyze:
            payload["findings"] = [f.__dict__ for f in findings]
        if classifications:
            payload["classifications"] = classifications
        if osint_items:
            payload["osint"] = [it.__dict__ for it in osint_items]
        if active_finds:
            payload["active"] = [f.__dict__ for f in active_finds]
        out.write_text(json.dumps(payload, indent=2))
        console.print(f"\nFull results written to [bold]{out}[/bold]")


def _analyze(result, config, want_text: bool = False):
    """Download each document found and scan it for leaks. Returns (findings, texts), where each
    finding is tagged with its document url and texts (when want_text) maps url -> (title, type, text)
    for a later classification pass, so documents aren't downloaded twice."""
    import asyncio

    from webatlas.analysis.extract import MAX_PARSE_BYTES, extract_document
    from webatlas.analysis.findings import scan_document
    from webatlas.analyzer import ANALYZABLE
    from webatlas.fetcher import Fetcher, FetchError
    from webatlas.safety import UnsafeTargetError

    targets = [d for d in result.documents if d.doc_type in ANALYZABLE]
    found: list = []
    texts: dict = {}

    async def go():
        async with Fetcher(config) as fetcher:
            with Progress(TextColumn("[bold cyan]Analysing"), BarColumn(), MofNCompleteColumn(),
                          TimeElapsedColumn(), console=console, transient=True) as prog:
                task = prog.add_task("", total=len(targets))
                for doc in targets:
                    prog.advance(task)
                    try:
                        resp = await fetcher.get(doc.final_url, max_bytes=MAX_PARSE_BYTES)
                    except (FetchError, UnsafeTargetError):
                        continue
                    if not resp.ok or not resp.body:
                        continue
                    extracted = await asyncio.to_thread(extract_document, resp.body, doc.doc_type)
                    for f in await asyncio.to_thread(scan_document, extracted):
                        f.url = doc.final_url
                        found.append(f)
                    if want_text and extracted.text.strip():
                        title = extracted.metadata.get("title", "") or getattr(doc, "title", "")
                        texts[doc.final_url] = (title, doc.doc_type, extracted.text)

    asyncio.run(go())
    return found, texts


def _classify(texts: dict) -> list[dict]:
    """Label each document with an AI category and summary. Needs a configured model; prints a
    friendly note and returns [] when none is reachable."""
    from webatlas.ai.classify import classify_document
    from webatlas.ai.client import LLMClient

    client = LLMClient()
    if not client.available():
        console.print(f"\n[yellow]No model reachable at {client.config.url}[/yellow] — skipping "
                      "classification. Start Ollama, or set WEBATLAS_LLM_URL. (Leak detection still ran.)")
        return []
    rows: list[dict] = []
    with Progress(TextColumn("[bold cyan]Classifying"), BarColumn(), MofNCompleteColumn(),
                  console=console, transient=True) as prog:
        task = prog.add_task("", total=len(texts))
        for url, (title, doc_type, text) in texts.items():
            prog.advance(task)
            category, summary = classify_document(client, title, doc_type, text)
            if category:
                rows.append({"url": url, "doc_type": doc_type, "category": category, "summary": summary})
    _print_classifications(rows)
    return rows


def _print_classifications(rows: list[dict]) -> None:
    if not rows:
        console.print("\n[dim]No documents could be classified.[/dim]")
        return
    console.print(f"\n[bold]{len(rows)} documents classified[/bold]")
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Category", width=14)
    table.add_column("Document", overflow="fold")
    table.add_column("Summary", max_width=48, overflow="fold")
    for r in sorted(rows, key=lambda r: r["category"]):
        table.add_row(f"[cyan]{r['category']}[/cyan]", r["url"], r["summary"])
    console.print(table)


def _active(url: str, config, confirmed: bool):
    """Actively probe for sensitive paths. Refuses without explicit ownership confirmation."""
    import asyncio

    from webatlas.active import probe_target
    from webatlas.fetcher import Fetcher
    if not confirmed:
        console.print("\n[red]--active needs --i-own-this-target[/red] to confirm you're authorised "
                      "to probe this site. Skipped.")
        return []

    async def go():
        async with Fetcher(config) as fetcher:
            with console.status("Probing for exposed paths…"):
                return await probe_target(url, fetcher, owner_confirmed=True)

    finds = asyncio.run(go())
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    console.print(f"\n[bold]Active probe[/bold] — {len(finds)} exposed path(s) found")
    if finds:
        table = Table(show_lines=False, header_style="bold")
        table.add_column("Severity", width=9)
        table.add_column("Issue", overflow="fold")
        table.add_column("URL", overflow="fold")
        for f in sorted(finds, key=lambda f: f.sort_key()):
            colour = colors.get(f.severity, "white")
            table.add_row(f"[{colour}]{f.severity}[/{colour}]", f.title, f.url)
        console.print(table)
    return finds


def _osint(url: str):
    """Query crt.sh for subdomains and the Wayback Machine for archived URLs, then print a summary."""
    import httpx

    from webatlas.recon.osint import fetch_subdomains, fetch_wayback
    with httpx.Client(follow_redirects=True) as client, \
            console.status("Querying crt.sh and the Wayback Machine…"):
        sub = fetch_subdomains(url, client)
        wb = fetch_wayback(url, client)
    items = sub.items + wb.items
    subs = [i.name for i in sub.items]
    console.print(f"\n[bold]OSINT[/bold] — {len(subs)} subdomains, {len(wb.items)} archived URLs")
    for err in (sub.error, wb.error):
        if err:
            console.print(f"  [yellow]{err}[/yellow]")
    if subs:
        table = Table(show_lines=False, header_style="bold", title="Subdomains (crt.sh)")
        table.add_column("Subdomain", overflow="fold")
        for s in sorted(subs):
            table.add_row(s)
        console.print(table)
    return items


def _print_recon(recon) -> None:
    """Print passive recon: detected technologies and extracted endpoints."""
    order = ["tech", "endpoint", "subdomain", "wayback"]
    label = {"tech": "Technology", "endpoint": "Endpoint", "subdomain": "Subdomain", "wayback": "Archived URL"}
    kinds: dict[str, int] = {}
    for r in recon:
        kinds[r.kind] = kinds.get(r.kind, 0) + 1
    parts = [f"{label.get(k, k)}: {kinds[k]}" for k in order if kinds.get(k)]
    console.print(f"\n[bold]{len(recon)} recon items[/bold] — " + ", ".join(parts))
    tech = sorted((r for r in recon if r.kind == "tech"), key=lambda r: r.category)
    if tech:
        table = Table(show_lines=False, header_style="bold", title="Technologies")
        table.add_column("Category", width=12)
        table.add_column("Name", overflow="fold")
        table.add_column("Detail", overflow="fold")
        for r in tech:
            table.add_row(f"[cyan]{r.category}[/cyan]", r.name, r.detail)
        console.print(table)


def _print_security(security) -> None:
    """Print the deduplicated passive security findings (headers, cookies, disclosure, etc.)."""
    order = ["critical", "high", "medium", "low", "info"]
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    sev: dict[str, int] = {}
    for r in security:
        sev[r.severity] = sev.get(r.severity, 0) + 1
    parts = [f"[{colors[s]}]{s}: {sev[s]}[/{colors[s]}]" for s in order if sev.get(s)]
    console.print(f"\n[bold]{len(security)} passive security findings[/bold] — " + ", ".join(parts))
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity", width=9)
    table.add_column("Issue", max_width=38, overflow="fold")
    table.add_column("Host", overflow="fold")
    table.add_column("Pages", justify="right", width=6)
    for r in sorted(security, key=lambda r: order.index(r.severity) if r.severity in order else 9):
        colour = colors.get(r.severity, "white")
        table.add_row(f"[{colour}]{r.severity}[/{colour}]", r.title, r.host, str(r.count))
    console.print(table)


def _print_findings(findings) -> None:
    from collections import Counter

    if not findings:
        console.print("\n[bold green]No leaks found[/bold green] in the documents analysed.")
        return
    sev = Counter(f.severity for f in findings)
    order = ["critical", "high", "medium", "low", "info"]
    colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    parts = [f"[{colors[s]}]{s}: {sev[s]}[/{colors[s]}]" for s in order if sev.get(s)]
    console.print(f"\n[bold]{len(findings)} findings[/bold] — " + ", ".join(parts))
    table = Table(show_lines=False, header_style="bold")
    table.add_column("Severity", width=9)
    table.add_column("Finding", max_width=36, overflow="fold")
    table.add_column("Document", overflow="fold")
    table.add_column("Detail", max_width=34, overflow="fold")
    shown = sorted(findings, key=lambda f: order.index(f.severity) if f.severity in order else 9)[:40]
    for f in shown:
        colour = colors.get(f.severity, "white")
        table.add_row(f"[{colour}]{f.severity}[/{colour}]", f.title, getattr(f, "url", ""), f.detail)
    console.print(table)
    if len(findings) > 40:
        console.print(f"[dim]... and {len(findings) - 40} more (use --out to save them all)[/dim]")


@app.command()
def ui(
    port: int = typer.Option(5000, "--port", "-p", help="Port for the web interface."),
    host: str = typer.Option("127.0.0.1", "--host",
        help="Address to bind. Keep 127.0.0.1 for local use; 0.0.0.0 only inside a container "
             "(map it to 127.0.0.1 on the host — the console can start crawls)."),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the interface in your browser."),
    db: Path = typer.Option(Path("webatlas.db"), "--db", help="SQLite file for scan history."),
) -> None:
    """Open the scan console in your browser."""
    import os

    from webatlas.web import create_app

    host = os.environ.get("WEBATLAS_HOST", host)
    _serve(create_app(db_path=db), host, port, open_browser)


@app.command()
def demo(
    port: int = typer.Option(5000, "--port", "-p", help="Port for the web interface."),
    host: str = typer.Option("127.0.0.1", "--host", help="Address to bind (0.0.0.0 only inside a container)."),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the interface in your browser."),
    db: Path | None = typer.Option(None, "--db",
        help="SQLite file for the demo's scans (default: a fresh temporary file)."),
) -> None:
    """Try WebAtlas on a built-in sample website, fully offline.

    Every feature works — crawl, analysis, Ask AI, security, recon, OSINT and active probing —
    against a fictional college site served from memory. Nothing is sent over the network.
    """
    import os
    import tempfile

    from webatlas.demo import DEMO_URL, DemoSite, demo_resolver
    from webatlas.web import create_app

    site = DemoSite()
    if db is None:
        db = Path(tempfile.mkdtemp(prefix="webatlas-demo-")) / "demo.db"
    flask_app = create_app(db_path=db, allow_private=False, transport=site.transport(),
                           resolver=demo_resolver, osint_transport=site.osint_transport(),
                           demo_url=DEMO_URL)
    console.print(f"[bold]Demo mode[/bold] — scanning the sample site {DEMO_URL} from memory; "
                  "nothing leaves this machine.")
    _serve(flask_app, os.environ.get("WEBATLAS_HOST", host), port, open_browser)


def _serve(flask_app, host: str, port: int, open_browser: bool) -> None:
    import threading
    import webbrowser

    from werkzeug.serving import make_server

    # 127.0.0.1 by default on purpose: the console can start crawls, so it must not be reachable
    # from other machines. Werkzeug's threaded server is fine for one local user. Binding to a
    # non-loopback address (e.g. 0.0.0.0 in a container) widens that exposure, so warn.
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(f"[yellow]Warning:[/yellow] binding to {host} exposes the console beyond this "
                      "machine. In Docker, publish it to 127.0.0.1 on the host.")
    server = make_server(host, port, flask_app, threaded=True)
    shown = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{shown}:{port}"
    console.print(f"WebAtlas console running at [bold]{url}[/bold]  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Stopped.")


def _run_stoppable(crawler: Crawler, seeds: list[str]):
    """Run the crawl in a worker thread so Ctrl+C can stop it gracefully on every OS:
    the first Ctrl+C asks the crawler to finish and keeps its results, a second one quits."""
    import threading

    box: dict = {}

    def work() -> None:
        try:
            box["result"] = asyncio.run(crawler.crawl(seeds))
        except BaseException as exc:  # handed back to the main thread below
            box["error"] = exc

    thread = threading.Thread(target=work, name="webatlas-crawl", daemon=True)
    thread.start()
    try:
        while thread.is_alive():
            thread.join(0.25)
    except KeyboardInterrupt:
        console.print("[yellow]Stopping... (press Ctrl+C again to quit without results)[/yellow]")
        crawler.request_stop()
        try:
            while thread.is_alive():
                thread.join(0.25)
        except KeyboardInterrupt:
            raise typer.Exit(code=130) from None
    if "error" in box:
        raise box["error"]
    return box["result"]


def _print_summary(result) -> None:
    console.print(
        f"\n[bold]Crawled {len(result.pages)} pages[/bold], found [bold green]{len(result.documents)} "
        f"documents[/bold green] ({len(result.failures)} failures, "
        f"{len(result.skipped_by_robots)} skipped by robots.txt, {result.sitemap_urls} URLs from sitemaps, "
        f"{result.requests} requests)"
    )
    if result.stopped_early:
        console.print(f"[yellow]Stopped early: {result.stopped_early}. Results so far are shown.[/yellow]")
    if result.failures and (not result.pages or len(result.failures) <= 5):
        for failure in result.failures[:5]:
            console.print(f"  [yellow]![/yellow] {failure.url}: {failure.reason}")
    if not result.documents:
        return
    types = Counter(d.doc_type for d in result.documents)
    console.print("By type: " + ", ".join(f"{t}: {n}" for t, n in types.most_common()))

    table = Table(show_lines=False, header_style="bold")
    table.add_column("Type", width=6)
    table.add_column("Title", overflow="fold", max_width=45)
    table.add_column("URL", overflow="fold")
    table.add_column("Found by", width=12)
    for doc in result.documents[:25]:
        table.add_row(doc.doc_type, doc.title, doc.final_url, doc.detected_by)
    console.print(table)
    if len(result.documents) > 25:
        console.print(f"[dim]... and {len(result.documents) - 25} more (use --out to save them all)[/dim]")


if __name__ == "__main__":
    app()
