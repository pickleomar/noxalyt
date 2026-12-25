"""Development retrieval evaluation harness and CLI.

The suite uses only approved, safe synthetic development cases derived from the
repository knowledge snapshots. Held-out ENPCS/Market labels and expected
answers are never loaded into the index or used here.
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any

from noxalyt.contracts import RetrievalRequest
from noxalyt.knowledge.embedding import (
    DEFAULT_EMBEDDING_MODEL,
    FastEmbedEmbeddingProvider,
)
from noxalyt.knowledge.graph import (
    InMemoryKnowledgeGraph,
    Neo4jKnowledgeGraph,
)
from noxalyt.knowledge.ingest import ingest_directory
from noxalyt.knowledge.vector_index import (
    DEFAULT_INDEX_PATH,
    DEFAULT_INDEX_VERSION,
    VectorIndex,
    build_vector_index,
)
from noxalyt.paths import LOCAL_DATA, ROOT
from noxalyt.retrieval.real import LocalRetrievalService

DEFAULT_CASES_PATH = ROOT / "experiments/cases/retrieval/cases.json"
DEFAULT_RESULTS_JSON = ROOT / "experiments/cases/retrieval/results.json"
DEFAULT_RESULTS_MD = ROOT / "experiments/cases/retrieval/RESULTS.md"
DEFAULT_EMBEDDING_CACHE = LOCAL_DATA / "knowledge" / "model-cache"


def load_cases(path: str | Path = DEFAULT_CASES_PATH) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    cases = data.get("cases") if isinstance(data, dict) else data
    if not isinstance(cases, list) or not cases:
        raise ValueError("retrieval evaluation cases must be a non-empty list")
    seen: set[str] = set()
    validated: list[dict[str, Any]] = []
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each retrieval evaluation case must be an object")
        case_id = case.get("case_id")
        query = case.get("query")
        mode = case.get("mode")
        if not isinstance(case_id, str) or not case_id.strip() or case_id in seen:
            raise ValueError("case_id must be unique non-empty text")
        if not isinstance(query, str):
            raise ValueError(f"{case_id}: query must be a string")
        if mode not in {"none", "vector", "graph", "hybrid"}:
            raise ValueError(f"{case_id}: unsupported mode")
        limit = case.get("limit", 5)
        if type(limit) is not int or limit < 0:
            raise ValueError(f"{case_id}: limit must be a non-negative integer")
        scopes = case.get("scopes")
        if scopes is not None and (
            isinstance(scopes, str) or not all(isinstance(item, str) for item in scopes)
        ):
            raise ValueError(f"{case_id}: scopes must be a list of strings or null")
        expect = case.get("expect", {})
        if not isinstance(expect, dict):
            raise ValueError(f"{case_id}: expect must be an object")
        seen.add(case_id)
        validated.append(case)
    return validated


def _provenance_coverage(result, passage_entries: list[dict], fact_entries: list[dict]) -> dict:
    passage_by_id = {entry.get("passage_id"): entry for entry in passage_entries}
    fact_by_identity = {
        (entry.get("subject"), entry.get("predicate"), entry.get("object")): entry
        for entry in fact_entries
    }
    cited_passages = 0
    for passage in result.passages:
        entry = passage_by_id.get(passage.passage_id)
        if entry and entry.get("source_version") and entry.get("source_refs") \
                and entry.get("content_sha256"):
            cited_passages += 1
    cited_facts = 0
    for fact in result.graph_facts:
        entry = fact_by_identity.get((fact.subject, fact.predicate, fact.object))
        if entry and (entry.get("source_refs") or entry.get("evidence_ids")):
            cited_facts += 1
    passage_coverage = cited_passages / len(result.passages) if result.passages else 1.0
    fact_coverage = cited_facts / len(result.graph_facts) if result.graph_facts else 1.0
    if result.passages and result.graph_facts:
        overall = (cited_passages + cited_facts) / (len(result.passages) + len(result.graph_facts))
    elif result.passages:
        overall = passage_coverage
    elif result.graph_facts:
        overall = fact_coverage
    else:
        overall = 1.0
    return {
        "passage_coverage": passage_coverage,
        "graph_fact_coverage": fact_coverage,
        "overall": overall,
        "cited_passages": cited_passages,
        "cited_facts": cited_facts,
    }


def _evaluate_case(service: LocalRetrievalService, case: dict[str, Any]) -> dict[str, Any]:
    request = RetrievalRequest(
        query=case["query"],
        case_id=case.get("case_id_value"),
        mode=case["mode"],
        limit=case.get("limit", 5),
    )
    scopes = case.get("scopes")
    started = time.perf_counter()
    result = service.retrieve(request, scopes=scopes)
    latency_ms = (time.perf_counter() - started) * 1000.0
    expect = case.get("expect", {})

    passages_provenance = [
        entry for entry in result.provenance if entry.get("kind") == "passage"
    ]
    facts_provenance = [
        entry for entry in result.provenance if entry.get("kind") == "graph_fact"
    ]
    coverage = _provenance_coverage(result, passages_provenance, facts_provenance)
    summaries = [entry for entry in result.provenance if "status" in entry]
    document_ids = [entry.get("document_id") for entry in passages_provenance]
    fact_objects = [fact.object for fact in result.graph_facts]

    checks: dict[str, bool] = {}
    expect_no_results = bool(expect.get("no_results", False))
    checks["no_results"] = (
        (not result.passages and not result.graph_facts)
        if expect_no_results else True
    )
    if not expect_no_results:
        if "min_passages" in expect:
            checks["min_passages"] = len(result.passages) >= expect["min_passages"]
        if "max_passages" in expect:
            checks["max_passages"] = len(result.passages) <= expect["max_passages"]
        if "min_graph_facts" in expect:
            checks["min_graph_facts"] = len(result.graph_facts) >= expect["min_graph_facts"]
        if "max_graph_facts" in expect:
            checks["max_graph_facts"] = len(result.graph_facts) <= expect["max_graph_facts"]
        if "any_document_ids" in expect:
            expected_docs = set(expect["any_document_ids"])
            checks["any_document_ids"] = bool(expected_docs.intersection(document_ids))
        if "top_document_ids" in expect:
            expected_top = set(expect["top_document_ids"])
            checks["top_document_ids"] = bool(
                document_ids and document_ids[0] in expected_top
            )
        if "any_fact_objects" in expect:
            expected_facts = set(expect["any_fact_objects"])
            checks["any_fact_objects"] = bool(expected_facts.intersection(fact_objects))
        if "any_fact_subjects" in expect:
            expected_subjects = set(expect["any_fact_subjects"])
            checks["any_fact_subjects"] = bool(
                expected_subjects.intersection(fact.subject for fact in result.graph_facts)
            )
    checks["provenance_complete"] = coverage["overall"] == 1.0
    checks["limit_respected"] = (
        len(result.passages) <= min(case.get("limit", 5), service.max_limit)
        and len(result.graph_facts) <= min(case.get("limit", 5), service.max_limit)
    )
    if expect.get("backend"):
        checks["expected_backend"] = any(
            entry.get("backend") == expect["backend"] for entry in summaries
        )
    if expect.get("summary_status"):
        checks["summary_status"] = any(
            entry.get("status") == expect["summary_status"] for entry in summaries
        )

    return {
        "case_id": case["case_id"],
        "query": case["query"],
        "mode": case["mode"],
        "scopes": list(scopes) if scopes is not None else None,
        "limit": case.get("limit", 5),
        "passed": all(checks.values()),
        "checks": checks,
        "passage_count": len(result.passages),
        "graph_fact_count": len(result.graph_facts),
        "document_ids": document_ids,
        "fact_objects": fact_objects,
        "provenance_coverage": coverage,
        "limit_respected": checks["limit_respected"],
        "backend_calls": len(summaries),
        "backend_statuses": [
            {"backend": entry.get("backend"), "status": entry.get("status")}
            for entry in summaries
        ],
        "latency_ms": round(latency_ms, 3),
    }


def evaluate_retrieval(
    service: LocalRetrievalService,
    cases: list[dict[str, Any]],
    *,
    index_metadata: dict[str, Any] | None = None,
    graph_backend: str = "in-memory",
    embedding_model: str | None = None,
) -> dict[str, Any]:
    """Run development cases and return a JSON-serializable report."""
    results = [_evaluate_case(service, case) for case in cases]
    by_mode: dict[str, dict[str, Any]] = {}
    for mode in ("none", "vector", "graph", "hybrid"):
        mode_results = [item for item in results if item["mode"] == mode]
        if not mode_results:
            continue
        by_mode[mode] = {
            "cases": len(mode_results),
            "passed": sum(1 for item in mode_results if item["passed"]),
            "average_latency_ms": round(
                sum(item["latency_ms"] for item in mode_results) / len(mode_results), 3
            ),
            "average_provenance_coverage": round(
                sum(item["provenance_coverage"]["overall"] for item in mode_results)
                / len(mode_results), 6
            ),
            "total_backend_calls": sum(item["backend_calls"] for item in mode_results),
        }
    passed = sum(1 for item in results if item["passed"])
    summary = {
        "suite": "retrieval-development-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "embedding_model": embedding_model,
        "graph_backend": graph_backend,
        "index_metadata": index_metadata or {},
        "total_cases": len(results),
        "passed_cases": passed,
        "failed_cases": len(results) - passed,
        "pass_rate": round(passed / len(results), 6) if results else 0.0,
        "average_provenance_coverage": round(
            sum(item["provenance_coverage"]["overall"] for item in results)
            / len(results), 6
        ) if results else 0.0,
        "by_mode": by_mode,
        "cases": results,
    }
    return summary


def format_markdown_report(summary: dict[str, Any]) -> str:
    lines = [
        "# Retrieval development evaluation results",
        "",
        f"- Suite: `{summary['suite']}`",
        f"- Generated: `{summary['generated_at']}`",
        f"- Embedding model: `{summary.get('embedding_model')}`",
        f"- Graph backend: `{summary.get('graph_backend')}`",
        f"- Cases: **{summary['total_cases']}**; passed: **{summary['passed_cases']}**; "
        f"failed: **{summary['failed_cases']}**",
        f"- Average provenance/citation coverage: "
        f"**{summary['average_provenance_coverage']:.3f}**",
        "",
        "## Per-mode summary",
        "",
        "| Mode | Cases | Passed | Avg latency (ms) | Avg provenance coverage | Backend calls |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for mode, data in summary["by_mode"].items():
        lines.append(
            f"| `{mode}` | {data['cases']} | {data['passed']} | "
            f"{data['average_latency_ms']:.3f} | "
            f"{data['average_provenance_coverage']:.3f} | {data['total_backend_calls']} |"
        )
    lines.extend([
        "",
        "## Cases",
        "",
        "| Case | Mode | Scopes | Passed | Passages | Facts | Coverage | Latency (ms) |",
        "|---|---|---|---:|---:|---:|---:|---:|",
    ])
    for item in summary["cases"]:
        scopes = ", ".join(item["scopes"] or []) or "(none)"
        lines.append(
            f"| `{item['case_id']}` | `{item['mode']}` | {scopes} | "
            f"{'yes' if item['passed'] else 'NO'} | {item['passage_count']} | "
            f"{item['graph_fact_count']} | {item['provenance_coverage']['overall']:.3f} | "
            f"{item['latency_ms']:.3f} |"
        )
    failed = [item for item in summary["cases"] if not item["passed"]]
    if failed:
        lines.extend(["", "## Failed cases", ""])
        for item in failed:
            lines.append(f"- `{item['case_id']}`: checks `{item['checks']}`")
    lines.extend([
        "",
        "## Scope and caveats",
        "",
        "- This is a small development suite over approved synthetic/reference "
        "snapshots, not a held-out operational benchmark.",
        "- No held-out ENPCS/Market labels or expected answers are used as "
        "retrieval sources.",
        "- Latency includes the local embedding call and local index/graph lookup "
        "on this machine; it is not an inference latency measurement.",
        "- The graph backend and embedding model are recorded above for the run "
        "that produced this artifact.",
        "",
    ])
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build the local knowledge index and run retrieval development evaluation."
    )
    parser.add_argument("--source", default=str(ROOT / "data/knowledge/sources"))
    parser.add_argument("--cases", default=str(DEFAULT_CASES_PATH))
    parser.add_argument("--index", default=str(DEFAULT_INDEX_PATH))
    parser.add_argument("--output-json", default=str(DEFAULT_RESULTS_JSON))
    parser.add_argument("--output-md", default=str(DEFAULT_RESULTS_MD))
    parser.add_argument("--embedding-model", default=DEFAULT_EMBEDDING_MODEL)
    parser.add_argument("--embedding-cache", default=str(DEFAULT_EMBEDDING_CACHE))
    parser.add_argument("--local-files-only", action="store_true")
    parser.add_argument("--graph-backend", choices=("memory", "neo4j"), default="memory")
    parser.add_argument("--neo4j-uri", default="bolt://127.0.0.1:17687")
    parser.add_argument("--neo4j-user", default="neo4j")
    parser.add_argument("--neo4j-password", default="noxalyt-local-dev")
    parser.add_argument("--neo4j-database", default="neo4j")
    parser.add_argument("--max-limit", type=int, default=20)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    corpus = ingest_directory(args.source)
    provider = FastEmbedEmbeddingProvider(
        model_name=args.embedding_model,
        cache_dir=args.embedding_cache,
        local_files_only=args.local_files_only,
    )
    index = build_vector_index(
        corpus,
        provider,
        args.index,
        index_version=DEFAULT_INDEX_VERSION,
        max_limit=args.max_limit,
    )
    if args.graph_backend == "neo4j":
        graph = Neo4jKnowledgeGraph(
            args.neo4j_uri,
            args.neo4j_user,
            args.neo4j_password,
            database=args.neo4j_database,
            max_limit=args.max_limit,
        )
        graph.ingest_corpus(corpus, replace=True)
    else:
        graph = InMemoryKnowledgeGraph(max_limit=args.max_limit)
        graph.ingest_corpus(corpus)
    service = LocalRetrievalService(
        index,
        graph,
        provider,
        max_limit=args.max_limit,
    )
    try:
        cases = load_cases(args.cases)
        summary = evaluate_retrieval(
            service,
            cases,
            index_metadata=index.metadata(),
            graph_backend=args.graph_backend,
            embedding_model=provider.model_name,
        )
    finally:
        service.close()
    output_json = Path(args.output_json)
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8")
    output_md = Path(args.output_md)
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_md.write_text(format_markdown_report(summary), encoding="utf-8")
    print(json.dumps({
        "total_cases": summary["total_cases"],
        "passed_cases": summary["passed_cases"],
        "failed_cases": summary["failed_cases"],
        "average_provenance_coverage": summary["average_provenance_coverage"],
        "output_json": str(output_json),
        "output_md": str(output_md),
    }, indent=2))
    return 0 if summary["failed_cases"] == 0 else 1


__all__ = [
    "DEFAULT_CASES_PATH",
    "DEFAULT_EMBEDDING_CACHE",
    "DEFAULT_RESULTS_JSON",
    "DEFAULT_RESULTS_MD",
    "evaluate_retrieval",
    "format_markdown_report",
    "load_cases",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())
