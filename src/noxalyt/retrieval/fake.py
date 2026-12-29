"""Deterministic Phase 1 retrieval stub.

This is intentionally not a real vector or graph implementation. It exists so
the workflow, tool gateway, API, and persistence layers can be built and tested
against the stable ``RetrievalService`` contract before Phase 2.
"""

from noxalyt.contracts import GraphFact, Passage, RetrievalRequest, RetrievalResult

VALID_RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}


class FakeRetrievalService:
    """Return clearly labelled stub context for contract integration tests."""

    def retrieve(self, request: RetrievalRequest) -> RetrievalResult:
        if request.mode not in VALID_RETRIEVAL_MODES:
            raise ValueError(f"unsupported retrieval mode: {request.mode}")
        if request.limit < 0:
            raise ValueError("retrieval limit must be non-negative")

        passages = []
        graph_facts = []
        if request.limit > 0 and request.mode in {"vector", "hybrid"}:
            passages.append(Passage(
                passage_id="phase-1-stub-passage",
                text="Phase 1 stub retrieval passage to be replaced with approved knowledge in Phase 2.",
                source_id="phase-1-stub",
                source_version="0",
                score=1.0,
                evidence_ids=[],
            ))
        if request.limit > 0 and request.mode in {"graph", "hybrid"}:
            graph_facts.append(GraphFact(
                subject=request.case_id or "case",
                predicate="has_stub_context",
                object="phase-1-stub",
                source_refs=["phase-1-stub"],
                evidence_ids=[],
            ))

        return RetrievalResult(
            mode=request.mode,
            passages=passages[:request.limit],
            graph_facts=graph_facts[:request.limit],
            provenance=[{
                "backend": "phase-1-stub",
                "mode": request.mode,
                "query": request.query,
                "limit": request.limit,
                "passage_count": len(passages[:request.limit]),
                "graph_fact_count": len(graph_facts[:request.limit]),
            }],
        )
