"""LLMOps registry, ingestion, configuration, and audit tests."""

from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.agents.fake import FakeWorkflowRunner
from noxalyt.contracts import AuditEvent, RunRecord, WorkflowConfig
from noxalyt.llmops.config import canonical_json, config_identity
from noxalyt.llmops.ingest import BenchmarkIngestError, ingest_benchmarks, main as ingest_main
from noxalyt.llmops.registry import (
    build_run_detail,
    record_slm_investigation,
    record_workflow_result,
)
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SCHEMA_VERSION, SqliteStateStore


def sample_summary():
    return {
        "split": "enpcs-replay",
        "projection": "web-audit-v1",
        "capture_groups": ["group-a"],
        "manifest_sha256": "a" * 64,
        "labels_sha256": "b" * 64,
        "models": {
            "mist": {
                "cases": 4,
                "accuracy": 0.5,
                "coverage": 1.0,
                "failure_reasons": {"truncated_json": 1},
                "latency_s": {"median": 1.25, "p95": 2.5},
                "serving_config": {"secret": "RAW_SERVING_SECRET_SHOULD_NOT_BE_INGESTED"},
            },
        },
        "inference_settings": {"context": 4096, "output_tokens": 512},
        "serving_registry_version": "serving-registry-v1",
        "serving_configs": {
            "mist": {
                "model_alias": "mist",
                "model": "mist",
                "model_config_id": "model:mist:v1",
                "model_family": "MiST-8B-GGUF",
                "prompt_version": "case-investigation-v4",
                "prompt_config_id": "prompt:case-investigation-v4",
                "prompt_template_sha256": "c" * 64,
                "serving_config_id": "serving:test:mist:case-investigation-v4",
                "serving_registry_version": "serving-registry-v1",
                "runtime_backend": "vllm",
                "settings": {"num_ctx": 4096, "num_predict": 512},
            },
        },
        "git_revision": "abc123",
        "git_worktree_dirty": True,
    }


def write_summary(root: Path, directory: str = "run-1", *, summary=None,
                  results: str = '{"case_id":"case-1","decision":"RAW_CASE_DECISION_SHOULD_NOT_LEAK"}\n'):
    run_dir = root / directory
    run_dir.mkdir(parents=True)
    (run_dir / "summary.json").write_text(
        json.dumps(summary if summary is not None else sample_summary()), encoding="utf-8"
    )
    (run_dir / "results.jsonl").write_text(results, encoding="utf-8")
    return run_dir


class LLMOpsConfigTests(unittest.TestCase):
    def test_config_identity_is_canonical_and_kind_sensitive(self):
        first = config_identity("workflow", {"b": 1, "a": 2})
        second = config_identity("workflow", {"a": 2, "b": 1})
        self.assertEqual(first, second)
        self.assertEqual(first[0], f"cfg:{first[1][:16]}")
        self.assertEqual(canonical_json({"b": 1, "a": 2}), '{"a":2,"b":1}')
        self.assertNotEqual(first[0], config_identity("benchmark", {"a": 2, "b": 1})[0])
        with self.assertRaises(ValueError):
            config_identity("workflow", {"bad": object()})
        with self.assertRaises(ValueError):
            config_identity("", {"a": 1})
        with self.assertRaises(ValueError):
            config_identity("workflow", ["not", "an", "object"])


class LLMOpsStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "state.sqlite3"
        self.store = SqliteStateStore(self.database)

    def test_migration_upgrade_preserves_existing_data_and_adds_registry(self):
        self.store.append_audit(AuditEvent(
            run_id="old-run", case_id="case-1", event_type="workflow.completed",
            payload_ref="run:old-run", timestamp="2026-12-31T00:00:00+00:00",
        ), payload={"status": "completed"})
        self.assertEqual(self.store.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))
        self.assertIn(4, self.store.schema_versions())
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TABLE llmops_runs")
            db.execute("DROP TABLE llmops_config_versions")
            db.execute("DELETE FROM schema_migrations WHERE version = 4")
        upgraded = SqliteStateStore(self.database)
        self.assertEqual(upgraded.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))
        self.assertEqual(upgraded.list_audit_events(case_id="case-1")[0]["event_type"],
                         "workflow.completed")
        saved = upgraded.save_config_version(kind="workflow", config={"model": "mist"})
        self.assertEqual(saved["kind"], "workflow")

    def test_config_run_upsert_filters_pagination_and_validation(self):
        saved_config = self.store.save_config_version(kind="workflow", config={"model": "mist"})
        self.assertEqual(saved_config["config"], {"model": "mist"})
        self.assertEqual(saved_config["config_version"],
                         self.store.save_config_version(kind="workflow", config={"model": "mist"})["config_version"])

        def record(run_id, *, model="mist", source_type="workflow", status="completed"):
            return RunRecord(
                run_id=run_id, config_version=saved_config["config_version"],
                dataset="case-workflow", model=model, prompt_version="case-investigation-v4",
                retrieval_mode="hybrid", agent_mode="single",
                metrics={"status": status}, failures=[],
            )

        first, inserted = self.store.save_llmops_run(
            record("run-a"), source_type="workflow", status="completed",
            source_ref="case-1", detail={"case_id": "case-1"},
            created_at="2026-12-31T00:00:00+00:00",
        )
        self.assertTrue(inserted)
        self.assertEqual(first["detail"], {"case_id": "case-1"})
        second, inserted = self.store.save_llmops_run(
            record("run-b", model="qwen"), source_type="benchmark", status="paused",
            created_at="2026-12-31T00:01:00+00:00",
        )
        self.assertTrue(inserted)
        updated, inserted = self.store.save_llmops_run(
            record("run-a", status="paused"), source_type="workflow", status="paused",
            source_ref="case-1", detail={"case_id": "case-1", "updated": True},
        )
        self.assertFalse(inserted)
        self.assertEqual(updated["created_at"], first["created_at"])
        self.assertEqual(updated["status"], "paused")
        self.assertEqual(updated["detail"]["updated"], True)
        self.assertNotIn("detail", self.store.list_llmops_runs()[0][0])

        items, total = self.store.list_llmops_runs()
        self.assertEqual(total, 2)
        self.assertEqual({item["run_id"] for item in items}, {"run-a", "run-b"})
        filtered, total = self.store.list_llmops_runs(source_type="benchmark", model="qwen")
        self.assertEqual(total, 1)
        self.assertEqual(filtered[0]["run_id"], "run-b")
        paged, total = self.store.list_llmops_runs(limit=1, offset=1)
        self.assertEqual(total, 2)
        self.assertEqual(len(paged), 1)
        configs, config_total = self.store.list_config_versions()
        self.assertEqual(config_total, 1)
        self.assertEqual(configs[0]["config_version"], saved_config["config_version"])

        with self.assertRaises(ValueError):
            self.store.save_llmops_run(
                RunRecord(
                    run_id="bad", config_version="cfg:missing", dataset="x", model="mist",
                    prompt_version="v", retrieval_mode="none", agent_mode="single",
                    metrics={}, failures=[],
                ),
                source_type="workflow", status="completed",
            )
        with self.assertRaises(ValueError):
            self.store.save_llmops_run(
                RunRecord(
                    run_id="bad-2", config_version=saved_config["config_version"], dataset="x",
                    model="mist", prompt_version="v", retrieval_mode="none", agent_mode="single",
                    metrics=[], failures=[],
                ),
                source_type="workflow", status="completed",
            )

    def test_audit_filters_pagination_and_count(self):
        for index in range(3):
            self.store.append_audit(AuditEvent(
                run_id=f"run-{index % 2}", case_id="case-1" if index != 2 else None,
                event_type="proposal.created" if index != 1 else "workflow.completed",
                payload_ref=f"ref:{index}", timestamp=f"2026-12-31T00:0{index}:00+00:00",
            ), payload={"index": index})
        self.assertEqual(len(self.store.list_audit_events()), 3)
        self.assertEqual(len(self.store.list_audit_events(case_id="case-1")), 2)
        self.assertEqual(self.store.list_audit_events(run_id="run-1")[0]["event_id"], 2)
        self.assertEqual(len(self.store.list_audit_events(event_type="proposal.created")), 2)
        paged = self.store.list_audit_events(limit=1, offset=1)
        self.assertEqual([item["payload"]["index"] for item in paged], [1])
        self.assertEqual(self.store.count_audit_events(case_id="case-1"), 2)
        self.assertEqual(self.store.count_audit_events(event_type="proposal.created"), 2)
        with self.assertRaises(ValueError):
            self.store.list_audit_events(limit=0)

    def test_workflow_and_slm_helpers_register_config_metrics_and_audit(self):
        case = {"alert": {"evidence_ids": ["evt-1", "evt-2"]}}
        config = WorkflowConfig("stub", "phase-1-stub", "hybrid", "single")
        result = FakeWorkflowRunner().run("case-1", config, case, FakeRetrievalService())
        self.store.save_workflow_run(config, result)
        saved = record_workflow_result(self.store, config, result)
        self.assertEqual(saved["source_type"], "workflow")
        self.assertEqual(saved["metrics"]["proposed_actions"], 1)
        self.assertEqual(saved["failures"], [])
        detail = build_run_detail(self.store, self.store.get_llmops_run(result.run_id))
        self.assertEqual(detail["workflow"]["status"], "completed")
        self.assertEqual(detail["workflow"]["evidence_ids"], ["evt-1", "evt-2"])
        self.assertEqual(len(detail["workflow"]["findings"]), 1)
        self.assertEqual(len(detail["proposals"]), 1)
        self.assertEqual(detail["proposals"][0]["receipts"], [])

        slm_config = {
            "model_alias": "mist", "prompt_version": "case-investigation-v4",
            "serving_config_id": "serving:test:mist:case-investigation-v4",
        }
        running = record_slm_investigation(
            self.store, run_id="slm-1", case_id="case-1", model="mist",
            config=slm_config, state="running",
        )
        self.assertEqual(running["status"], "running")
        self.assertEqual(running["failures"], [])
        completed = record_slm_investigation(
            self.store, run_id="slm-1", case_id="case-1", model="mist",
            config=slm_config, state="complete",
            result={"decision": {"verdict": "review"}, "metrics": {"elapsed_s": 0.5}},
        )
        self.assertEqual(completed["status"], "completed")
        self.assertEqual(completed["metrics"]["elapsed_s"], 0.5)
        self.assertEqual(completed["detail"]["decision"], {"verdict": "review"})
        self.assertEqual([event["event_type"] for event in
                          self.store.list_audit_events(run_id="slm-1")],
                         ["slm.started", "slm.completed"])
        failed = record_slm_investigation(
            self.store, run_id="slm-2", case_id="case-1", model="mist",
            config=slm_config, state="failed", error="The model output did not pass validation.",
            failure_metrics={"failure_reason": "schema_validation"},
        )
        self.assertEqual(failed["failures"], ["schema_validation"])
        self.assertEqual(failed["detail"]["state"], "failed")
        self.assertEqual(self.store.list_audit_events(run_id="slm-2")[0]["event_type"], "slm.failed")


class BenchmarkIngestTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "bench"
        self.root.mkdir()
        self.database = Path(self.temporary.name) / "state.sqlite3"
        self.store = SqliteStateStore(self.database)
        write_summary(self.root)

    def test_ingest_is_idempotent_redacted_and_dry_run_safe(self):
        dry = ingest_benchmarks(self.store, self.root, dry_run=True)
        self.assertEqual((dry["found"], dry["would_insert"], dry["inserted"]), (1, 1, 0))
        self.assertEqual(self.store.list_llmops_runs()[1], 0)
        self.assertEqual(self.store.count_audit_events(), 0)

        report = ingest_benchmarks(self.store, self.root)
        self.assertEqual((report["found"], report["inserted"], report["updated"]), (1, 1, 0))
        self.assertEqual(report["errors"], [])
        run = report["runs"][0]
        saved = self.store.get_llmops_run(run["run_id"])
        self.assertEqual(saved["source_type"], "benchmark")
        self.assertEqual(saved["dataset"], "enpcs-replay:web-audit-v1")
        self.assertEqual(saved["metrics"]["accuracy"], 0.5)
        self.assertEqual(saved["failures"], ["truncated_json: 1"])
        self.assertEqual(saved["detail"]["artifact"]["summary_path"], "run-1/summary.json")
        self.assertEqual(saved["detail"]["artifact"]["results_path"], "run-1/results.jsonl")
        self.assertEqual(len(saved["detail"]["artifact"]["summary_sha256"]), 64)
        self.assertFalse(saved["detail"]["artifact"]["summary_path"].startswith("/"))
        self.assertNotIn("RAW_CASE_DECISION_SHOULD_NOT_BE_LEAK", json.dumps(saved))
        self.assertNotIn("RAW_SERVING_SECRET_SHOULD_NOT_BE_INGESTED", json.dumps(saved))
        self.assertEqual(
            self.store.list_audit_events(run_id=run["run_id"])[0]["event_type"],
            "llmops.run.ingested",
        )

        again = ingest_benchmarks(self.store, self.root)
        self.assertEqual((again["inserted"], again["updated"]), (0, 1))
        self.assertEqual(self.store.list_llmops_runs()[1], 1)
        self.assertEqual(
            len(self.store.list_audit_events(run_id=run["run_id"])), 1
        )

    def test_ingest_skips_malformed_summary_and_cli_dry_run(self):
        bad = write_summary(self.root, "bad", summary={"models": "not-an-object"})
        report = ingest_benchmarks(self.store, self.root)
        self.assertEqual(len(report["errors"]), 1)
        self.assertEqual(report["errors"][0]["path"], "bad/summary.json")
        self.assertEqual(report["inserted"], 1)
        self.assertTrue(bad.is_dir())

        output = io.StringIO()
        original = sys.stdout
        try:
            sys.stdout = output
            code = ingest_main([
                "--database", str(self.database), "--root", str(self.root),
                "--dry-run", "--json",
            ])
        finally:
            sys.stdout = original
        self.assertEqual(code, 1)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["would_update"], 1)
        self.assertEqual(len(payload["errors"]), 1)
        with self.assertRaises(BenchmarkIngestError):
            ingest_benchmarks(self.store, Path(self.temporary.name) / "missing")


if __name__ == "__main__":
    unittest.main()
