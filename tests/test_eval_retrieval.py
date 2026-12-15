"""Guard rail for retrieval quality (the R in RAG).

The rest of the suite checks the AI pipeline *runs*; this checks it *retrieves the right document*.
It indexes the labelled golden set with the real offline embedder and asserts that the correct
document is in the top 5 for most questions. Deterministic (blake2b hashing embedder, no model, no
network), so it never flakes. If a change to chunking, embeddings or ranking regresses retrieval,
this fails. Run the full report with: python scripts/eval_retrieval.py --verbose
"""

from __future__ import annotations

from evals.golden_retrieval import CASES, CORPUS
from scripts.eval_retrieval import evaluate

# Current scores: recall@5 95%, recall@1 85% (see scripts/eval_retrieval.py --verbose).
# Floors sit below that with headroom; because the eval is deterministic, a drop means a real
# regression, not noise. Raise these if retrieval improves.
RECALL_AT_5_FLOOR = 0.85
RECALL_AT_1_FLOOR = 0.75


def test_golden_set_is_well_formed():
    keys = {d.key for d in CORPUS}
    assert len(keys) == len(CORPUS), "document keys must be unique"
    assert len(CASES) >= 20, "keep at least twenty labelled questions"
    for case in CASES:
        assert case.expect in keys, f"question points at unknown document: {case.expect}"


def test_retrieval_recall_meets_floor():
    res = evaluate(k=5, depth=10)
    assert res["recall@5"] >= RECALL_AT_5_FLOOR, (
        f"recall@5 {res['recall@5']:.0%} below floor {RECALL_AT_5_FLOOR:.0%}; misses: {res['misses']}")
    assert res["recall@1"] >= RECALL_AT_1_FLOOR, (
        f"recall@1 {res['recall@1']:.0%} below floor {RECALL_AT_1_FLOOR:.0%}")
