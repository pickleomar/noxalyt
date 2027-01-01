"""Idempotent ingestion of redacted benchmark summaries into LLMOps."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from noxalyt.contracts import AuditEvent, RunRecord
from noxalyt.paths import ROOT
from noxalyt.state.store import SqliteStateStore

_CONFIG_KEYS = (
    "model_alias",
    "model",
    "model_config_id",
    "model_family",
    "model_digest_pin",
    "declared_profile",
    "profile_sha256",
    "prompt_version",
    "prompt_config_id",
    "prompt_template_sha256",
    "serving_config_id",
    "serving_registry_version",
    "runtime_backend",
    "settings",
)


class BenchmarkIngestError(ValueError):
    """A local benchmark summary could not be ingested safely."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")
    return cleaned[:48] or "run"


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise BenchmarkIngestError("summary path is outside the ingest root") from exc


def _summary_records(summary_path: Path, root: Path) -> list[dict[str, Any]]:
    path = summary_path.resolve()
    rel_summary = _relative(path, root)
    try:
        summary = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BenchmarkIngestError("summary.json is not readable JSON") from exc
    if not isinstance(summary, dict):
        raise BenchmarkIngestError("summary.json must be a JSON object")
    models = summary.get("models")
    if (not isinstance(models, dict) or not models
            or not all(isinstance(alias, str) and isinstance(value, dict)
                       for alias, value in models.items())):
        raise BenchmarkIngestError("summary.json has no valid model results")

    serving_configs = summary.get("serving_configs")
    if not isinstance(serving_configs, dict):
        serving_configs = {}
    summary_sha = _sha256_file(path)
    results_path = path.with_name("results.jsonl")
    rel_results = None
    results_sha = None
    if results_path.is_file():
        rel_results = _relative(results_path, root)
        results_sha = _sha256_file(results_path)

    split = summary.get("split") if isinstance(summary.get("split"), str) else path.parent.name
    projection = summary.get("projection") if isinstance(summary.get("projection"), str) else None
    dataset = f"{split}:{projection}" if projection else split
    records: list[dict[str, Any]] = []
    for alias in sorted(models):
        model_metrics = models[alias]
        serving = serving_configs.get(alias)
        if not isinstance(serving, dict):
            serving = {}
        config = {key: serving[key] for key in _CONFIG_KEYS if key in serving}
        config.setdefault("model_alias", alias)
        config.setdefault("prompt_version", "unknown")
        inference_settings = summary.get("inference_settings")
        if "settings" not in config and isinstance(inference_settings, dict):
            config["settings"] = inference_settings

        failure_reasons = model_metrics.get("failure_reasons")
        failures: list[str] = []
        if isinstance(failure_reasons, dict):
            failures = [
                f"{reason}: {count}" for reason, count in sorted(failure_reasons.items())
            ]
        metrics = {
            key: value for key, value in model_metrics.items() if key != "serving_config"
        }
        run_hash = hashlib.sha256(
            f"{rel_summary}\n{alias}\n{summary_sha}".encode("utf-8")
        ).hexdigest()[:12]
        run_id = f"benchmark:{_slug(path.parent.name)}:{_slug(alias)}:{run_hash}"
        detail = {
            "artifact": {
                "summary_path": rel_summary,
                "results_path": rel_results,
                "summary_sha256": summary_sha,
                "results_sha256": results_sha,
            },
            "split": split,
            "projection": projection,
            "capture_groups": summary.get("capture_groups", []),
            "manifest_sha256": summary.get("manifest_sha256"),
            "labels_sha256": summary.get("labels_sha256"),
            "git_revision": summary.get("git_revision"),
            "git_worktree_dirty": summary.get("git_worktree_dirty"),
            "serving_registry_version": summary.get("serving_registry_version"),
            "serving_config_id": config.get("serving_config_id"),
        }
        record = RunRecord(
            run_id=run_id,
            config_version="",
            dataset=dataset,
            model=str(serving.get("model_alias") or alias),
            prompt_version=str(config.get("prompt_version") or "unknown"),
            retrieval_mode="none",
            agent_mode="single",
            metrics=metrics,
            failures=failures,
        )
        records.append({
            "record": record,
            "config": config,
            "detail": detail,
            "source_ref": rel_summary,
        })
    return records


def ingest_benchmarks(store: SqliteStateStore, root: str | Path, *,
                      dry_run: bool = False) -> dict[str, Any]:
    """Scan ``summary.json`` files and upsert safe benchmark run records."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise BenchmarkIngestError("ingest root is not a directory")
    summary_files = sorted(root_path.rglob("summary.json"))
    result: dict[str, Any] = {
        "summaries": len(summary_files),
        "found": 0,
        "inserted": 0,
        "updated": 0,
        "would_insert": 0,
        "would_update": 0,
        "errors": [],
        "runs": [],
    }
    for summary_path in summary_files:
        try:
            records = _summary_records(summary_path, root_path)
        except BenchmarkIngestError as exc:
            try:
                rel = _relative(summary_path, root_path)
            except BenchmarkIngestError:
                rel = "summary.json"
            result["errors"].append({"path": rel, "error": str(exc)})
            continue
        for item in records:
            record: RunRecord = item["record"]
            result["found"] += 1
            existing = store.get_llmops_run(record.run_id)
            if dry_run:
                action = "would_insert" if existing is None else "would_update"
                result[action] += 1
                result["runs"].append({
                    "run_id": record.run_id,
                    "dataset": record.dataset,
                    "model": record.model,
                    "action": action,
                })
                continue
            saved_config = store.save_config_version(kind="benchmark", config=item["config"])
            record.config_version = saved_config["config_version"]
            audit_event = AuditEvent(
                run_id=record.run_id,
                case_id=None,
                event_type="llmops.run.ingested",
                payload_ref=f"artifact:{item['source_ref']}",
                timestamp=_now(),
            )
            saved, inserted = store.save_llmops_run(
                record,
                source_type="benchmark",
                source_ref=item["source_ref"],
                status="completed",
                detail=item["detail"],
                audit_event=audit_event,
                audit_payload={
                    "source_type": "benchmark",
                    "config_version": record.config_version,
                    "dataset": record.dataset,
                    "model": record.model,
                    "summary_sha256": item["detail"]["artifact"]["summary_sha256"],
                },
            )
            action = "inserted" if inserted else "updated"
            result[action] += 1
            result["runs"].append({
                "run_id": saved["run_id"],
                "config_version": saved["config_version"],
                "dataset": saved["dataset"],
                "model": saved["model"],
                "action": action,
            })
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        default=str(ROOT / "data/local/cases.sqlite3"),
        help="SQLite state database path",
    )
    parser.add_argument("--root", required=True, help="Directory containing benchmark summary.json files")
    parser.add_argument("--dry-run", action="store_true", help="Inspect only; write nothing")
    parser.add_argument("--json", action="store_true", help="Print machine-readable output")
    args = parser.parse_args(argv)
    store = SqliteStateStore(args.database)
    report = ingest_benchmarks(store, args.root, dry_run=args.dry_run)
    if args.json:
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        print(
            f"found={report['found']} inserted={report['inserted']} "
            f"updated={report['updated']} would_insert={report['would_insert']} "
            f"would_update={report['would_update']} errors={len(report['errors'])}"
        )
        for error in report["errors"]:
            print(f"error: {error['path']}: {error['error']}", file=sys.stderr)
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
