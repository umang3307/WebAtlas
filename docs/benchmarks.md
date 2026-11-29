# Benchmarks

These numbers measure **WebAtlas's own work** — fetching through the HTTP stack, parsing HTML,
extracting links, the passive security checks and recon, writing to the database, and analysing
documents. The site is generated and served from memory with no latency and no politeness delay,
so the network is taken out of the picture.

Real crawls are much slower than this, on purpose: WebAtlas waits `--delay` seconds (0.5 by
default) between requests to the same host, and real servers take time to answer. On a real site
the crawl is bound by that politeness and the server, not by WebAtlas — at the default delay a
single host is crawled at about 2 requests per second, against the 150+ pages per second WebAtlas
can process.

Run them yourself:

```bash
python scripts/benchmark.py                       # 250, 1,000 and 2,500 pages
python scripts/benchmark.py --pages 5000 --out my-results.md
```

The generated site has sections of 25 pages; every page links to its section and 3 unique
documents (alternating PDF and DOCX) and carries a CMS generator tag, a versioned script and an
API call, so the passive checks and recon have real work to do.

## Results

Measured in a 2-vCPU Linux container.

WebAtlas 2.0.0a1 · Python 3.13.18 · Linux x86_64 · 2026-11-29

### Crawl (in-memory results, as the CLI uses)

| Pages | Documents | Requests | Time | Pages/s | Passive + recon off |
|---:|---:|---:|---:|---:|---:|
| 252 | 750 | 1,003 | 1.60 s | 158 | 161 pages/s |
| 1,002 | 3,000 | 4,003 | 6.30 s | 159 | 172 pages/s |
| 2,502 | 7,500 | 10,003 | 16.12 s | 155 | 186 pages/s |

### Crawl written to the database (as the scan console uses)

| Pages | Documents | Time | Pages/s | Database size |
|---:|---:|---:|---:|---:|
| 252 | 750 | 1.62 s | 155 | 1.4 MB |
| 1,002 | 3,000 | 7.23 s | 139 | 5.3 MB |
| 2,502 | 7,500 | 17.48 s | 143 | 7.7 MB |

### Document analysis (download, extract, scan for leaks)

| Documents | Findings | Time | Documents/s |
|---:|---:|---:|---:|
| 750 | 2,750 | 1.37 s | 547 |

Peak memory (whole run): 90 MB

**Reading the results**

- Throughput is flat from 250 to 2,500 pages: crawl cost grows linearly with site size.
- Memory stays under 100 MB for the whole run, including a 2,500-page, 7,500-document crawl;
  the console streams results to the database as it goes rather than holding them.
- The passive security checks and recon add roughly 5–15% to crawl time.
- Writing to the database (the console's path) costs about 10% over in-memory results.
