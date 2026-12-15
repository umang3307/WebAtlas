# WebAtlas 🕸️

**A self-hosted crawler that finds every public document on a website and maps it as a knowledge graph.**

Point it at a college, school or company site. WebAtlas reads its `robots.txt` and sitemap, crawls the
site breadth-first, and records every PDF, Word, Excel, PowerPoint and archive file it links to, with the
page it was found on. No paid APIs, no API keys.

> **Status: v2, feature-complete.** A crawler WebAtlas owns end to end (replacing the Bright Data
> hackathon version), with document analysis, a local-first AI layer, passive and opt-in active
> security checks, reconnaissance, and a scan console in light and dark. Try it offline in one
> command: `webatlas demo`.

---

## What's new in v2

| | v1 (hackathon) | v2 |
|---|---|---|
| Fetching pages | Bright Data Scraper Studio (paid, trial ended) | Own async crawler (`httpx`) |
| Finding pages | AI-generated collector per domain | `robots.txt` + `sitemap.xml` + breadth-first crawl |
| Following links | Selected pages only (`max_depth=0`) | Configurable depth and page budget |
| Spotting documents | File extension only | Extension, `Content-Type`, `Content-Disposition` and magic bytes |
| JavaScript sites | Handled by Bright Data | Optional headless-browser fallback (Playwright) |
| Security | User URL passed to a shell command | SSRF guard on every request and redirect, no shell calls, UI output escaped |
| Interfaces | Web UI | Scan console (light and dark) with a live site map, history and export, plus a `webatlas` CLI with the same options |
| Analysis | None | Document leak analysis, local-first AI Q&A, passive security checks, recon and OSINT, opt-in active probing |
| Tests | None | 301 tests against fake websites (no network needed), plus a live-site workflow |

## How it works

```
seed URL
  │
  ├─ SSRF guard ─────── refuse localhost, private and cloud-metadata addresses (every redirect hop too)
  ├─ robots.txt ─────── skip disallowed paths, honour Crawl-delay
  ├─ sitemap.xml ────── add pages no menu links to (gzip and sitemap indexes supported)
  ▼
priority queue (breadth-first, documents first)
  │
  ├─ page ──► fetch HTML ──► extract links ──► same-site pages  → queue (until max depth)
  │                                       └──► document links   → queue as "doc"
  │          (if the "page" is really a file, e.g. /download.php?id=5 → record it as a document)
  │
  └─ doc  ──► HEAD (or first 4 KB) ──► confirm by Content-Type / filename / magic bytes ──► record
  ▼
Domain → Page → Document graph (SQLite) ──► interactive graph UI
```

Politeness is built in: a per-host delay, a small number of concurrent requests, retries with backoff
that respect `Retry-After`, and size limits on every download.

## Quick start

```bash
git clone https://github.com/umang3307/WebAtlas.git
cd WebAtlas
pip install -e .
webatlas ui
```

That opens the scan console at `http://127.0.0.1:5000`. Requires Python 3.11.5 or newer.

### Try it without scanning anyone: `webatlas demo`

```bash
webatlas demo
```

Opens the console on a built-in sample website (a fictional college on the reserved `.example`
domain) served entirely from memory — **nothing is sent over the network**. Every feature works
against it: the crawl and live map, document analysis, Ask AI, security findings, recon, OSINT and
the opt-in active probe. It's the quickest way to see what WebAtlas does, or to show it to someone.

For a verified install, where every dependency is pinned and checked against a known hash, use the lock file:

```bash
pip install --require-hashes -r requirements.lock
pip install --no-deps -e .
```

### Run with Docker

```bash
docker compose up --build        # then open http://127.0.0.1:5000
```

or without Compose (add `webatlas demo --no-open` at the end to run the offline demo instead):

```bash
docker build -t webatlas .
docker run --rm -p 127.0.0.1:5000:5000 -v webatlas-data:/data webatlas
```

The console can start crawls, so the port is published to **`127.0.0.1` only** — keep it that way.
Scan history is kept in the `webatlas-data` volume. For the optional AI layer, point it at Ollama on
your host with `-e WEBATLAS_LLM_URL=http://host.docker.internal:11434/v1`, or enable the bundled
`ollama` service in `docker-compose.yml`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/console-dark.png">
  <img alt="The WebAtlas scan console: a live map of the site beside its documents and security findings" src="docs/console-light.png">
</picture>

### The scan console

- **Light or dark.** The sun/moon button in the sidebar switches theme; it follows your system setting
  until you choose, and remembers your choice.
- **Start a scan** from an address, or click **Choose sections…** to pick which parts of the site to start from.
- **Pick a size:** Quick, Standard or Deep, or adjust depth, page limit, time limit, request delay and more.
  Every command-line option is in the form too — sitemap, subdomains, off-site documents, downloading,
  browser rendering, robots.txt, passive scan, recon and crawl diagnosis.
  Tick **No limit** on depth, pages, time or file confirmation for a full crawl; the console warns you
  first, and Stop always keeps what was found.
- **Watch it live.** The map places the start page at the centre and pages on rings by link depth, one slice per
  site section; documents appear around the page that links to them. Click a page to see only its files.
- **Explore the results:** search, filter by file type, see where each file was found and how it was confirmed,
  and check the Issues tab for pages that failed or were skipped because of robots.txt.
- **Analyze documents** (a button on a finished scan) downloads the files found and flags what they leak:
  author names and internal usernames in metadata, software versions, internal and network paths, email
  addresses, hard-coded secrets (API keys, tokens, private keys) and "confidential" markers. Each finding has
  a severity, and secrets are **masked** by default — with a per-finding Reveal/Hide control, so you decide
  whether to see the raw value.
- **Passive security scanning** (the *Security* tab) inspects each page's own response as it's crawled —
  no extra requests, nothing intrusive — for weak or missing security headers (HSTS, CSP, X-Content-Type-Options,
  clickjacking protection, Referrer-Policy), insecure cookie flags, server/version disclosure, pages served over
  HTTP, directory listings, forms that submit over HTTP, and mixed content. Findings are deduplicated per host
  with a count ("no CSP on 240 pages"). It's on by default and sends no requests of its own.
- **Passive reconnaissance** (the *Recon* tab) reads the pages already crawled — no extra requests — to
  **fingerprint technologies** (server, language, framework, CMS, JS libraries, analytics, CDN, e-commerce,
  with versions when a header or tag exposes one) and to **extract endpoint paths** (API routes and app URLs
  found in markup and inline JavaScript, with static assets and documents filtered out). Deduplicated per host
  with a count; on by default.
- **OSINT recon** (a button in the *Recon* tab, or `--osint` on the CLI) adds **subdomains** from
  certificate-transparency logs ([crt.sh](https://crt.sh)) and **archived URLs** from the
  [Wayback Machine](https://web.archive.org). This is the one recon feature that makes outbound
  requests — to those public services, never to the target — so it is **opt-in**: you trigger it, and
  it runs as a background job that fills in the Recon tab.
- **Active probing** (opt-in, in the *Security* tab or `--active --i-own-this-target`) is the one intrusive
  feature: it requests sensitive paths a site doesn't link to — exposed `.git`/`.env`, backups, SQL dumps,
  private keys, `server-status`, `phpinfo` — and reports what's actually there. It is **off by default and
  gated on an explicit "I own this target" confirmation**, rate-limited, never follows a redirect to another
  host, and requires a content signature for every hit (with "not found" baselines learnt per kind of path)
  to keep false positives low. Nothing runs without the confirmation.
- **Self-healing** — when a crawl comes back nearly empty, WebAtlas diagnoses why from the start page's
  signals and tells you what to do: a JavaScript-rendered site with no links in its HTML, a start URL
  blocked by robots.txt or returning an error, links that all point off-scope, and so on. (It already
  re-fetches link-poor pages in a real browser on its own when rendering is available.)
- **Ask AI** (the *Ask AI* tab on an analysed scan) builds a searchable index of the documents' text and
  answers questions about them with citations back to the source files. It also labels each document with a
  category and one-line summary. It is **local-first**: with [Ollama](https://ollama.com) (or any
  OpenAI-compatible endpoint) it writes generated answers; with no model at all it falls back to a built-in
  offline search that still finds the most relevant passages. No API key is required, and nothing leaves your
  machine unless you point it at a hosted API yourself. See [AI layer](#ai-layer-optional) below.
- **Stop** a scan at any time and keep what it found; **Resume** a scan that was interrupted or stopped.
  **Export** to CSV or JSON (streamed, so even a scan with hundreds of thousands of documents exports without
  being held in memory). Scans are written to `webatlas.db` as they run and listed in the sidebar.

The console only listens on `127.0.0.1`, rejects requests addressed to other host names (DNS rebinding),
accepts only JSON for actions (CSRF), sends a strict Content-Security-Policy, and shows text from crawled
sites strictly as text.

### Command line

```bash
webatlas crawl https://www.example.edu --depth 2 --max-pages 200 --max-time 300 --out results.json
```

Useful options:

| Option | What it does |
|---|---|
| `--analyze` | download the documents found and flag what they leak |
| `--classify` | label each analysed document with an AI category and summary (implies `--analyze`) |
| `--osint` | look up subdomains (crt.sh) and archived URLs (Wayback) — queries those public services |
| `--active --i-own-this-target` | opt-in active probe for exposed sensitive paths |
| `--download` | hash documents with SHA-256 and drop duplicates |
| `--render` | headless browser for JavaScript-only pages |
| `--no-sitemap`, `--no-subdomains`, `--no-offsite-documents` | narrow what is crawled |
| `--no-passive`, `--no-recon`, `--no-diagnose` | skip the passive checks, recon or the empty-crawl diagnosis |
| `--no-robots` | ignore robots.txt — only for sites you own or may test |
| `--delay 1.0`, `--concurrency 4`, `--doc-checks 500` | politeness and limits |

Run `webatlas crawl --help` for all of them, and `webatlas demo` for the offline demo.

### Limits

The defaults (depth 2, 100 pages, 1,000 confirmed files) keep an accidental scan of a huge site short.
Every one of them can be lifted: pass `0` for `--max-pages`, `--max-time` or `--doc-checks`, or use
`--unlimited` to lift them all, including depth. Press Ctrl+C once to stop and keep the results.
Politeness settings (delay per host, parallel requests, robots.txt) always apply, and crawler traps such as
endlessly repeating paths are skipped automatically.

### AI layer (optional)

WebAtlas can classify documents and answer questions about them. It talks to any OpenAI-compatible
endpoint and defaults to a local [Ollama](https://ollama.com) install, so it runs free and offline:

```bash
ollama pull llama3.1          # a chat model, for generated answers and classification
ollama pull nomic-embed-text  # an embedding model, for better search (optional)
```

Configuration is entirely by environment variable — never from the web UI, so a page you've opened in the
console can't point WebAtlas at another host:

| Variable | Default | Purpose |
|----------|---------|---------|
| `WEBATLAS_LLM_URL` | `http://localhost:11434/v1` | OpenAI-compatible base URL |
| `WEBATLAS_LLM_MODEL` | `llama3.1` | chat model (answers, classification) |
| `WEBATLAS_LLM_EMBED_MODEL` | `nomic-embed-text` | embedding model |
| `WEBATLAS_LLM_KEY` | *(unset)* | API key — only needed for a hosted endpoint |

Everything degrades gracefully. With **no model reachable**, document search still works using a built-in,
dependency-free offline embedder (a hashing bag-of-words), and the *Ask AI* tab returns the most relevant
passages instead of a written answer. Point `WEBATLAS_LLM_URL` at a hosted API and set `WEBATLAS_LLM_KEY`
only if you deliberately want answers generated off your machine. On the command line, `--classify` labels
each analysed document (needs a chat model):

```bash
webatlas crawl https://www.example.edu --classify
```

The index is built from the text analysis already extracted, so **analyse a scan before asking questions**.
Documents' text is sent to whichever model you configure; with the default local Ollama it never leaves
your computer.

### How retrieval works (the R in RAG)

When you ask a question, WebAtlas retrieves the most relevant passages and (if a chat model is
reachable) has the model answer from them with citations — classic retrieval-augmented generation.
The pieces:

- **Chunking** (`webatlas/ai/chunk.py`): structure-aware, not fixed-size. Text is split on
  paragraph boundaries first, then sentence boundaries for long paragraphs, then hard-wrapped only
  as a last resort. Adjacent pieces are merged to a target of **~1,100 characters with 150
  characters of overlap**, so each chunk reads as a coherent unit. Capped at 60 chunks per document.
- **Embeddings** (`webatlas/ai/embeddings.py`): a configured embedding model when one is reachable,
  otherwise a built-in **512-dimension offline hashing bag-of-words** (stop-words removed, a light
  stemmer, blake2b hashing so vectors are identical across processes), L2-normalised and stored as
  packed `float32` in SQLite.
- **Ranking** (`webatlas/ai/rag.py`): the question is embedded the **same way the index was built**,
  then scored against every chunk by **cosine similarity** (exact, not an approximate index — fine
  for the few-thousand chunks one site yields). The top passages are returned; there is no second
  re-ranking stage.
- **No conversation memory** (yet): each question is answered independently against the index — there
  is no multi-turn history, so a follow-up like *"and who signed it?"* won't resolve. The only
  persistent state is the index itself. Multi-turn memory is a candidate for future work.

### Evaluating retrieval quality

Unit tests check that the pipeline runs; a separate eval checks that it retrieves the **right**
document. A labelled golden set (`evals/golden_retrieval.py`) pairs twenty natural-language
questions with the document that answers each, and the harness indexes the corpus with the real
offline embedder and reports how often the correct document is retrieved:

```bash
python scripts/eval_retrieval.py --verbose
```

Current scores (deterministic — the offline embedder has no randomness):

| Metric | Score |
|--------|-------|
| recall@1 | 85% |
| recall@5 | 95% |
| MRR | 0.908 |

`tests/test_eval_retrieval.py` enforces a floor on these, so a change that regresses chunking,
embeddings or ranking fails CI. The questions are paraphrased rather than copied from the documents,
so the eval measures retrieval rather than string matching.

### JavaScript-heavy sites (optional)

```bash
pip install -e ".[render]"
playwright install chromium
webatlas crawl https://www.example.edu --render
```

## Performance

WebAtlas processes about 150 pages per second and 550 documents per second on a small 2-vCPU
machine, with flat throughput from 250 to 2,500 pages and under 100 MB of memory — so a real crawl is
always bound by its politeness delay and the site, not by WebAtlas. The console stays light: static
files are cached, the font is preloaded, polling stops when nothing is running, and tables only
re-render when their data changes. See [docs/benchmarks.md](docs/benchmarks.md) and run
`python scripts/benchmark.py` to measure your own machine.

## Development

```bash
pip install -e ".[dev]"
pytest          # runs against a fake website, no network access needed
ruff check .
```

To try the crawler on a site running on your own machine, pass `--allow-private` to the CLI or set
`WEBATLAS_ALLOW_PRIVATE=1` before `webatlas ui`. Both are off by default.

### Dependencies

WebAtlas depends only on free, widely used open-source libraries and needs no API keys or paid services.
`requirements.lock` pins every package to an exact version and hash, using only releases at least a week
old. CI installs from it, runs `pip-audit` on it, and Dependabot reports new vulnerabilities. To update it:

```bash
uv pip compile pyproject.toml --universal --python-version 3.11.5 --generate-hashes \
  --exclude-newer "$(date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ)" -o requirements.lock
```

## Responsible use

Only scan sites you are allowed to scan. WebAtlas respects `robots.txt` and rate-limits itself by default;
keep it that way when crawling sites you don't own.

## Roadmap

- [x] **Phase 1:** own crawler: robots.txt, sitemaps, document detection, SSRF guard, CLI, tests
- [x] **Scan console:** live site map, scan settings, history, stop, CSV/JSON export
- [x] **Phase 2:** SQLAlchemy storage written during the crawl, resumable scans that survive a restart, streaming export
- [x] **Phase 3:** document analysis: metadata leaks, internal paths, emails, hard-coded secrets, confidential markers
- [x] **Phase 4:** AI layer: local-first LLM client (Ollama by default), document classification, RAG Q&A with citations, offline fallback
- [x] **Phase 5:** passive vulnerability scanning — security headers, cookies, disclosure, transport, mixed content (non-intrusive)
- [x] **Phase 6:** extra reconnaissance — technology fingerprinting, endpoint extraction, and OSINT (crt.sh subdomains, Wayback URLs)
- [x] **Shipping:** Docker + Docker Compose, deployment docs, MIT license
- [x] **Phase 7 — active testing (opt-in):** probes for sensitive exposed paths (.git/.env/backups/status), off by default and gated on an explicit "I own this target" confirmation
- [x] **Phase 8 — self-healing crawls:** diagnose a nearly-empty crawl and suggest a fix (JS-heavy, robots-blocked, bad seed, off-scope links)
- [x] **GUI revamp:** light and dark themes, full CLI parity in the scan form, motion and loading states
- [x] **Optimization pass:** static caching, font preload, render de-duplication
- [x] **Shipping:** offline demo (`webatlas demo`), benchmarks, screenshots
- [x] **Retrieval eval:** a labelled golden set and a CI-enforced recall@5 floor for Q&A (`scripts/eval_retrieval.py`)
- [ ] **Later:** multi-turn memory for *Ask AI* (follow-up questions), and LLM-graded answer quality on top of the retrieval eval

Each phase was followed by a quality review covering security, correctness, performance and
generated-code gaps, not just bugs.
