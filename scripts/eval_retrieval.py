"""Measure WebAtlas's document retrieval quality on a labelled golden set.

Indexes the golden corpus (evals/golden_retrieval.py) with the real pipeline — the offline
embedder, the real chunker, and the real cosine retriever — then asks each labelled question and
checks where the correct document lands. No model or network is needed, so it runs anywhere.

Reports:
  recall@1   — the correct document is the single best hit
  recall@5   — the correct document is among the top 5 (the headline metric)
  MRR        — mean reciprocal rank of the correct document (1.0 is perfect)

Usage:
  python scripts/eval_retrieval.py                 # full report, exits non-zero below the floor
  python scripts/eval_retrieval.py --k 5 --floor 0.8
  python scripts/eval_retrieval.py --verbose       # show every question's rank
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

# Allow running as `python scripts/eval_retrieval.py` from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evals.golden_retrieval import CASES, CORPUS  # noqa: E402
from webatlas.ai import rag  # noqa: E402
from webatlas.ai.indexer import AiIndexer  # noqa: E402
from webatlas.db import Database, DocumentRow  # noqa: E402

SCAN = "eval"


def build_index() -> tuple[Database, dict[str, int]]:
    """Seed the corpus as one scan's analysed content and build the offline AI index.

    Returns the database and a map from each document's label key to its stored document id.
    """
    db = Database(str(Path(tempfile.mkdtemp()) / "eval.db"))
    db.create_scan(SCAN, "http://eval", ["http://eval"], {}, "2026-01-01T00:00:00Z")
    db.set_status(SCAN, status="done", analysis_status="done", analyzed_docs=len(CORPUS))
    key_to_id: dict[str, int] = {}
    content = []
    for i, doc in enumerate(CORPUS, start=1):
        key_to_id[doc.key] = i
        url = f"http://eval/{doc.key}"
        with db.engine.begin() as conn:
            conn.execute(DocumentRow.__table__.insert(),
                         {"id": i, "scan_id": SCAN, "url": url, "final_url": url,
                          "title": doc.title, "doc_type": doc.doc_type})
        content.append({"scan_id": SCAN, "document_id": i, "url": url, "title": doc.title,
                        "doc_type": doc.doc_type, "text": doc.text})
    db.store_content(content)
    # client=None → the offline embedder, so the eval needs no model and is deterministic.
    AiIndexer(db, SCAN, client=None, classify=False).run()
    return db, key_to_id


def rank_of(db: Database, key_to_id: dict[str, int], question: str, expect: str, depth: int) -> int:
    """1-based rank of the first chunk from the expected document, or 0 if not in the top `depth`."""
    hits = rag.retrieve(db, SCAN, question, client=None, k=depth) or []
    want = key_to_id[expect]
    for pos, c in enumerate(hits, start=1):
        if c.document_id == want:
            return pos
    return 0


def evaluate(k: int = 5, depth: int = 10, verbose: bool = False) -> dict:
    db, key_to_id = build_index()
    ranks: list[int] = []
    rows = []
    for case in CASES:
        r = rank_of(db, key_to_id, case.question, case.expect, depth)
        ranks.append(r)
        rows.append((case.question, case.expect, r))
    n = len(ranks)
    hit_at = lambda kk: sum(1 for r in ranks if 1 <= r <= kk) / n   # noqa: E731
    mrr = sum((1.0 / r) for r in ranks if r) / n
    if verbose:
        print(f"{'rank':>4}  {'expected doc':<20}  question")
        print("-" * 78)
        for q, exp, r in rows:
            mark = str(r) if r else f">{depth}"
            print(f"{mark:>4}  {exp:<20}  {q}")
        print()
    return {"n": n, "recall@1": hit_at(1), f"recall@{k}": hit_at(k), "mrr": mrr,
            "misses": [(q, exp) for q, exp, r in rows if not (1 <= r <= k)]}


def main() -> None:
    ap = argparse.ArgumentParser(description="Evaluate WebAtlas document retrieval.")
    ap.add_argument("--k", type=int, default=5, help="Top-k for the headline recall metric.")
    ap.add_argument("--depth", type=int, default=10, help="How deep to look when ranking.")
    ap.add_argument("--floor", type=float, default=0.80,
                    help="Minimum recall@k to pass (process exits non-zero below it).")
    ap.add_argument("--verbose", action="store_true", help="Print each question's rank.")
    args = ap.parse_args()

    res = evaluate(k=args.k, depth=max(args.depth, args.k), verbose=args.verbose)
    key = f"recall@{args.k}"
    print(f"Questions:  {res['n']}")
    print(f"recall@1:   {res['recall@1']:.0%}")
    print(f"{key}:   {res[key]:.0%}")
    print(f"MRR:        {res['mrr']:.3f}")
    if res["misses"]:
        print(f"\nBelow top-{args.k} ({len(res['misses'])}):")
        for q, exp in res["misses"]:
            print(f"  [{exp}] {q}")
    ok = res[key] >= args.floor
    print(f"\n{'PASS' if ok else 'FAIL'} — {key} {res[key]:.0%} vs floor {args.floor:.0%}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
