import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.auth import LocalAuth
from apps.api.main import ROOT, create_app
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SqliteStateStore


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def alert_record(alert_id: str, evidence_id: str, *, triggered_at: str,
                 username: str = "alice", host: str = "web-1",
                 source_ip: str = "203.0.113.5") -> dict:
    return {
        "alert_id": alert_id,
        "rule_id": "web-test-rule" if alert_id != "alt-det" else "web-detection-rule",
        "triggered_at": triggered_at,
        "username": username,
        "host": host,
        "source_ip": source_ip,
        "evidence_ids": [evidence_id],
    }


def observation_record(observation_id: str, evidence_id: str, *, triggered_at: str,
                       host: str) -> dict:
    return {
        **alert_record(observation_id, evidence_id, triggered_at=triggered_at, host=host),
        "summary": "Below-threshold test signal.",
        "limitation": "Not enough to establish compromise.",
        "risk_score": 1,
        "alert_threshold": 4,
        "signals": {"example": [evidence_id]},
        "disposition": "observation",
    }


class CatalogApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.data_root = self.base / "data"
        self.data_root.mkdir()
        self.db = self.base / "cases.sqlite3"

        # Sample SSH bundle and raw record.
        sample = self.data_root / "samples/ssh/normalized"
        sample.mkdir(parents=True)
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, sample / name)
        raw_sample = self.data_root / "samples/ssh/raw"
        raw_sample.mkdir(parents=True)
        shutil.copy(ROOT / "data/samples/ssh/raw/login-sequence.txt",
                    raw_sample / "login-sequence.txt")

        self._make_ssh_run()
        self._make_web_review("market-one", alert_id="alt-shared", evidence_id="evt-web",
                              observation_id="obs-shared", event_count=42,
                              coverage={"status": "evaluated", "observed_kinds": ["http_request"]})
        self._make_web_detection("market-det", alert_id="alt-det", evidence_id="evt-det",
                                 event_count=10, coverage={"status": "evaluated"})
        self._make_web_review("enpcs-zero", alerts=[], evidence={}, event_count=25000,
                              coverage={
                                  "status": "insufficient_observed_telemetry",
                                  "observed_kinds": ["http_request"],
                                  "unobserved_session_kinds": [
                                      "session_client_change", "session_sign_in",
                                  ],
                                  "incomplete_session_events": 0,
                                  "candidates_without_network_comparison": 0,
                                  "internal_debug": "must not be exposed",
                              })
        self._make_web_detection("enpcs-det", alert_id="alt-enpcs", evidence_id="evt-enpcs",
                                 event_count=100, coverage={
                                     "status": "insufficient_observed_telemetry",
                                     "observed_kinds": ["http_request"],
                                     "unobserved_session_kinds": ["session_sign_in"],
                                 })
        self._make_unprocessed_runs()

        self.store = SqliteStateStore(self.db)
        self.app = create_app(
            data_root=self.data_root,
            database=self.db,
            evidence_root=self.base,
            web_dir=self.base / "missing-web",
            state_store=self.store,
            retrieval_service=FakeRetrievalService(),
            auth=LocalAuth.disabled(),
        )
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def _write_raw(self, relative: str, text: str) -> tuple[str, str]:
        path = self.base / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n", encoding="utf-8")
        return relative, hashlib.sha256(text.encode()).hexdigest()

    def _make_ssh_run(self):
        raw_rel, raw_sha = self._write_raw(
            "data/local/ssh/runs/ssh-run/raw/login.txt",
            "Dec 20 00:00:01 host sshd[1]: Accepted password for root from 10.0.0.2",
        )
        normalized = self.data_root / "local/ssh/runs/ssh-run/normalized"
        normalized.mkdir(parents=True)
        alert = alert_record("alt-shared", "evt-ssh", triggered_at="2026-12-20T00:00:02Z",
                             username="root", host="ssh-run", source_ip="10.0.0.2")
        observation = observation_record("obs-shared", "evt-ssh",
                                         triggered_at="2026-12-20T00:00:03Z", host="ssh-run")
        write_jsonl(normalized / "ssh-alerts.jsonl", [alert])
        (normalized / "ssh-investigations.jsonl").write_text("", encoding="utf-8")
        write_jsonl(normalized / "ssh-observations.jsonl", [observation])
        evidence = {
            "evt-ssh": {"raw_sha256": raw_sha, "raw_refs": [{"path": raw_rel, "line": 1}]},
        }
        (normalized / "ssh-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")

    def _make_web_review(self, run_id: str, *, alert_id: str | None = None,
                         evidence_id: str | None = None,
                         observations: list[dict] | None = None, alerts: list[dict] | None = None,
                         evidence: dict | None = None, observation_id: str | None = None,
                         event_count: int = 1, coverage: dict | None = None) -> None:
        run_dir = self.data_root / "local/web/runs" / run_id
        if alerts is None:
            raw_rel, raw_sha = self._write_raw(
                f"data/local/web/runs/{run_id}/raw/nginx.jsonl",
                json.dumps({"run_id": run_id, "line": "review raw record"}),
            )
            alert = alert_record(alert_id, evidence_id, triggered_at="2026-12-20T00:00:04Z",
                                 host=f"host-{run_id}")
            alerts = [alert]
            evidence = {evidence_id: {"raw_sha256": raw_sha,
                                      "raw_refs": [{"path": raw_rel, "line": 1}]}}
            if observation_id:
                observations = [observation_record(
                    observation_id, evidence_id, triggered_at="2026-12-20T00:00:05Z",
                    host=f"host-{run_id}",
                )]
        review = run_dir / "review"
        review.mkdir(parents=True, exist_ok=True)
        write_jsonl(review / "web-alerts.jsonl", alerts)
        (review / "web-investigations.jsonl").write_text("", encoding="utf-8")
        (review / "web-evidence.json").write_text(json.dumps(evidence or {}), encoding="utf-8")
        if observations:
            write_jsonl(review / "web-observations.jsonl", observations)
        normalized = run_dir / "normalized"
        normalized.mkdir(parents=True, exist_ok=True)
        (normalized / "web-events.jsonl").write_text("", encoding="utf-8")
        (normalized / "web-evidence.json").write_text(
            json.dumps(evidence or {}), encoding="utf-8")
        report = {"adapter": "web-audit-v1", "event_count": event_count}
        if coverage is not None:
            report["coverage"] = coverage
        (run_dir / "detection").mkdir(parents=True, exist_ok=True)
        (run_dir / "detection/web-detection-report.json").write_text(
            json.dumps(report), encoding="utf-8")

    def _make_web_detection(self, run_id: str, *, alert_id: str, evidence_id: str,
                            event_count: int, coverage: dict | None) -> None:
        raw_rel, raw_sha = self._write_raw(
            f"data/local/web/runs/{run_id}/raw/nginx.jsonl",
            json.dumps({"run_id": run_id, "line": "detection raw record"}),
        )
        run_dir = self.data_root / "local/web/runs" / run_id
        alert = alert_record(alert_id, evidence_id, triggered_at="2026-12-20T00:00:06Z",
                             host=f"host-{run_id}")
        detection = run_dir / "detection"
        detection.mkdir(parents=True, exist_ok=True)
        write_jsonl(detection / "web-alerts.jsonl", [alert])
        report = {"adapter": "web-audit-v1", "event_count": event_count,
                  "coverage": coverage or {"status": "evaluated"}}
        (detection / "web-detection-report.json").write_text(
            json.dumps(report), encoding="utf-8")
        normalized = run_dir / "normalized"
        normalized.mkdir(parents=True, exist_ok=True)
        (normalized / "web-events.jsonl").write_text("", encoding="utf-8")
        evidence = {evidence_id: {"raw_sha256": raw_sha,
                                  "raw_refs": [{"path": raw_rel, "line": 1}]}}
        (normalized / "web-evidence.json").write_text(json.dumps(evidence), encoding="utf-8")

    def _make_unprocessed_runs(self):
        normalized = self.data_root / "local/web/runs/enpcs-raw/normalized"
        normalized.mkdir(parents=True)
        # Malformed event line must never be parsed by discovery or source listing.
        (normalized / "web-events.jsonl").write_text("{this is not valid json\n", encoding="utf-8")
        (normalized / "web-evidence.json").write_text("{}", encoding="utf-8")
        raw_only = self.data_root / "local/web/runs/raw-only/raw"
        raw_only.mkdir(parents=True)
        (raw_only / "nginx.jsonl").write_text("not parsed\n", encoding="utf-8")
        broken = self.data_root / "local/web/runs/broken-review/review"
        broken.mkdir(parents=True)
        (broken / "web-alerts.jsonl").write_text("{bad\n", encoding="utf-8")

    def test_sources_and_status_discover_multi_lab_runs_lazily(self):
        sources = self.client.get("/api/sources")
        self.assertEqual(sources.status_code, 200)
        body = sources.json()
        self.assertEqual(body["mode"], "sources")
        by_id = {item["source_id"]: item for item in body["items"]}
        expected = {
            "ssh:samples", "ssh:ssh-run", "market-web:market-one", "market-web:market-det",
            "market-web:raw-only", "market-web:broken-review", "enpcs:enpcs-zero",
            "enpcs:enpcs-det", "enpcs:enpcs-raw",
        }
        self.assertTrue(expected <= by_id.keys())
        self.assertEqual(by_id["market-web:market-one"]["stage"], "review")
        self.assertEqual(by_id["market-web:market-one"]["alerts"], 1)
        self.assertEqual(by_id["market-web:market-one"]["events"], 42)
        self.assertEqual(by_id["market-web:market-det"]["kind"], "detection")
        self.assertEqual(by_id["enpcs:enpcs-det"]["lab_label"], "ENPCS")
        self.assertEqual(by_id["enpcs:enpcs-det"]["coverage"], {
            "status": "insufficient_observed_telemetry",
            "observed_kinds": ["http_request"],
            "unobserved_session_kinds": ["session_sign_in"],
        })
        self.assertEqual(by_id["enpcs:enpcs-zero"]["alerts"], 0)
        self.assertNotIn("internal_debug", by_id["enpcs:enpcs-zero"]["coverage"])
        self.assertEqual(by_id["enpcs:enpcs-raw"]["state"], "unprocessed")
        self.assertEqual(by_id["enpcs:enpcs-raw"]["stage"], "normalized")
        self.assertIsNone(by_id["enpcs:enpcs-raw"]["events"])
        self.assertEqual(by_id["market-web:raw-only"]["stage"], "raw")
        self.assertEqual(by_id["market-web:broken-review"]["state"], "error")
        serialized = json.dumps(body)
        self.assertNotIn(str(self.data_root), serialized)
        self.assertNotIn("review raw record", serialized)
        self.assertNotIn("not parsed", serialized)

        status = self.client.get("/api/status").json()
        self.assertEqual(status["mode"], "sources")
        self.assertEqual(status["state"], "ready")
        self.assertEqual(status["sources"], len(body["items"]))
        self.assertEqual(status["alerts"], 5)
        self.assertEqual(status["observations"], 2)
        self.assertEqual(status["events"], 42 + 10 + 25000 + 100)

    def test_aggregate_lists_isolate_errors_and_include_source_metadata(self):
        alerts = self.client.get("/api/alerts?limit=100")
        self.assertEqual(alerts.status_code, 200)
        body = alerts.json()
        self.assertEqual(body["total"], 5)
        self.assertEqual(body["unavailable_sources"], [{
            "source_id": "market-web:broken-review",
            "error": "The review bundle is incomplete.",
        }])
        shared = [item for item in body["items"] if item["alert_id"] == "alt-shared"]
        self.assertEqual({item["source_id"] for item in shared},
                         {"ssh:ssh-run", "market-web:market-one"})
        for item in body["items"]:
            self.assertIn("source_label", item)
            self.assertIn("lab", item)
            self.assertIn("lab_label", item)
            self.assertIn("run_id", item)
        market = [item for item in shared if item["source_id"] == "market-web:market-one"][0]
        self.assertEqual(market["source_label"], "Market web · market-one")
        self.assertEqual(market["lab"], "market-web")
        self.assertEqual(market["run_id"], "market-one")

        observations = self.client.get("/api/observations?limit=100").json()
        self.assertEqual(observations["total"], 2)
        self.assertEqual({item["source_id"] for item in observations["items"]},
                         {"ssh:ssh-run", "market-web:market-one"})
        self.assertEqual(observations["unavailable_sources"], body["unavailable_sources"])

        filtered = self.client.get("/api/alerts", params={"source": "market-web:market-one"}).json()
        self.assertEqual(filtered["total"], 1)
        self.assertNotIn("unavailable_sources", filtered)
        self.assertEqual(filtered["items"][0]["source_id"], "market-web:market-one")
        self.assertEqual(self.client.get(
            "/api/alerts", params={"source": "enpcs:enpcs-raw"}).json(),
            {"items": [], "total": 0})
        self.assertEqual(self.client.get(
            "/api/alerts", params={"source": "market-web:broken-review"}).status_code, 503)
        self.assertEqual(self.client.get(
            "/api/alerts", params={"source": "missing"}).status_code, 404)

    def test_detail_evidence_and_case_identity_are_source_scoped(self):
        ambiguous = self.client.get("/api/alerts/alt-shared")
        self.assertEqual(ambiguous.status_code, 409)
        self.assertEqual(self.client.get("/api/alerts/alt-shared/evidence/evt-web").status_code, 409)

        market = self.client.get("/api/alerts/alt-shared?source=market-web:market-one")
        ssh = self.client.get("/api/alerts/alt-shared?source=ssh:ssh-run")
        self.assertEqual(market.status_code, 200)
        self.assertEqual(ssh.status_code, 200)
        self.assertEqual(market.json()["alert"]["source_id"], "market-web:market-one")
        self.assertEqual(ssh.json()["alert"]["source_id"], "ssh:ssh-run")
        self.assertEqual(market.json()["source"]["run_id"], "market-one")
        self.assertEqual(ssh.json()["source"]["lab"], "ssh")

        web_record = self.client.get(
            "/api/alerts/alt-shared/evidence/evt-web?source=market-web:market-one")
        self.assertEqual(web_record.status_code, 200)
        self.assertIn("review raw record", web_record.json()["record"])
        ssh_record = self.client.get(
            "/api/alerts/alt-shared/evidence/evt-ssh?source=ssh:ssh-run")
        self.assertEqual(ssh_record.status_code, 200)
        self.assertIn("Accepted password", ssh_record.json()["record"])

        observations = self.client.get("/api/observations/obs-shared")
        self.assertEqual(observations.status_code, 409)
        observation = self.client.get(
            "/api/observations/obs-shared?source=market-web:market-one")
        self.assertEqual(observation.status_code, 200)
        self.assertEqual(observation.json()["alert"]["source_id"], "market-web:market-one")

        first = self.client.post(
            "/api/alerts/alt-shared/case?source=market-web:market-one")
        again = self.client.post(
            "/api/alerts/alt-shared/case?source=market-web:market-one")
        second = self.client.post("/api/alerts/alt-shared/case?source=ssh:ssh-run")
        self.assertEqual(first.status_code, 201)
        self.assertEqual(again.status_code, 200)
        self.assertEqual(second.status_code, 201)
        self.assertEqual(first.json(), again.json())
        self.assertNotEqual(first.json()["case_id"], second.json()["case_id"])

        cases = self.client.get("/api/cases").json()
        self.assertEqual(cases["total"], 2)
        self.assertEqual({item["source"]["source_id"] for item in cases["items"]},
                         {"market-web:market-one", "ssh:ssh-run"})
        filtered_cases = self.client.get(
            "/api/cases", params={"source": "ssh:ssh-run"}).json()
        self.assertEqual(filtered_cases["total"], 1)
        ssh_case_id = filtered_cases["items"][0]["case_id"]
        detail = self.client.get(f"/api/cases/{ssh_case_id}").json()
        self.assertEqual(detail["alert"]["source_id"], "ssh:ssh-run")
        self.assertEqual(detail["source"]["run_id"], "ssh-run")
        self.assertEqual(self.client.get(
            f"/api/cases/{ssh_case_id}/evidence/evt-ssh").status_code, 200)
        self.assertEqual(self.client.get(
            "/api/alerts/alt-shared?source=ssh:ssh-run").json()["case_id"], ssh_case_id)
        self.assertEqual(self.client.get(
            "/api/alerts/alt-shared?source=market-web:market-one").json()["case_id"],
            first.json()["case_id"])

    def test_detection_source_opens_cases_and_refreshes_cache(self):
        detail = self.client.get("/api/alerts/alt-det?source=market-web:market-det")
        self.assertEqual(detail.status_code, 200)
        self.assertIsNone(detail.json()["investigation"])
        self.assertEqual(detail.json()["source"]["kind"], "detection")
        self.assertEqual(detail.json()["source"]["adapter"], "web-audit-v1")

        enpcs = self.client.get("/api/alerts/alt-enpcs?source=enpcs:enpcs-det")
        self.assertEqual(enpcs.status_code, 200)
        self.assertEqual(enpcs.json()["alert"]["lab_label"], "ENPCS")
        self.assertEqual(enpcs.json()["source"]["coverage"]["status"],
                         "insufficient_observed_telemetry")
        self.assertEqual(self.client.post(
            "/api/alerts/alt-enpcs/case?source=enpcs:enpcs-det").status_code, 201)

        review_path = self.data_root / "local/web/runs/market-one/review/web-alerts.jsonl"
        raw_rel, raw_sha = self._write_raw(
            "data/local/web/runs/market-one/raw/extra.jsonl",
            json.dumps({"line": "added after first load"}),
        )
        extra = alert_record("alt-added", "evt-added", triggered_at="2026-12-20T00:01:00Z",
                             host="host-market-one")
        with review_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(extra) + "\n")
        evidence_path = self.data_root / "local/web/runs/market-one/review/web-evidence.json"
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        evidence["evt-added"] = {"raw_sha256": raw_sha,
                                 "raw_refs": [{"path": raw_rel, "line": 1}]}
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        refreshed = self.client.get(
            "/api/alerts", params={"source": "market-web:market-one"}).json()
        self.assertEqual(refreshed["total"], 2)
        self.assertEqual({item["alert_id"] for item in refreshed["items"]},
                         {"alt-shared", "alt-added"})


if __name__ == "__main__":
    unittest.main()
