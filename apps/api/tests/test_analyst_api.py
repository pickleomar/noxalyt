import hashlib
import json
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import ROOT, create_app


class AnalystApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "batch"
        self.data.mkdir()
        self.db = self.root / "cases.sqlite3"
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        self.raw = self.root / "data/samples/ssh/raw/login-sequence.txt"
        self.raw.parent.mkdir(parents=True)
        shutil.copy(ROOT / self.raw.relative_to(self.root), self.raw)
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.route = f"/api/alerts/{self.alert['alert_id']}"
        self.event_id = self.alert["evidence_ids"][-1]
        self.client = self.new_client()

    def new_client(self):
        client = TestClient(create_app(self.data, self.db, self.root))
        self.addCleanup(client.close)
        return client

    def test_full_case_flow_and_reload(self):
        matching = self.client.get("/api/alerts", params={"q": "REG-USER", "limit": 1}).json()
        self.assertEqual(matching, {"items": [self.alert], "total": 1})
        self.assertEqual(self.client.get("/api/alerts?offset=1").json()["items"], [])
        self.assertEqual(self.client.get("/api/alerts?q=unknown").json()["total"], 0)
        investigation = self.client.get(self.route).json()["investigation"]
        self.assertEqual(investigation["verified_failure_count"], 5)
        self.assertTrue(investigation["triggering_success_verified"])

        def open_case(_):
            return self.client.post(self.route + "/case")

        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = list(pool.map(open_case, range(2)))
        self.assertEqual({first.status_code, second.status_code}, {200, 201})
        self.assertEqual(first.json(), second.json())
        case_id = first.json()["case_id"]
        self.assertEqual(self.client.get(self.route).json()["case_id"], case_id)
        case_path = f"/api/cases/{case_id}"

        (self.data / "ssh-alerts.jsonl").write_text("")
        (self.data / "ssh-investigations.jsonl").write_text("")
        (self.data / "ssh-evidence.json").write_text("{}")
        restarted = self.new_client()
        self.assertEqual(restarted.get("/api/alerts").json()["total"], 0)
        self.assertEqual(restarted.get("/api/cases").json()["total"], 1)
        self.assertEqual(restarted.get(case_path).json()["investigation"], investigation)
        record = restarted.get(f"{case_path}/evidence/{self.event_id}").json()
        self.assertEqual(record["raw_ref"]["line"], 11)
        self.assertIn("Accepted password", record["record"])
        self.assertEqual(restarted.get(f"{case_path}/evidence/unrelated").status_code, 404)

    def test_missing_finding_and_missing_or_modified_evidence(self):
        (self.data / "ssh-investigations.jsonl").write_text("")
        restarted = self.new_client()
        self.assertIsNone(restarted.get(self.route).json()["investigation"])
        endpoint = f"{self.route}/evidence/{self.event_id}"
        self.raw.write_text(self.raw.read_text().replace("Accepted password", "Changed password"))
        self.assertEqual(restarted.get(endpoint).status_code, 409)
        self.raw.unlink()
        self.assertEqual(restarted.get(endpoint).status_code, 409)

    def test_cited_path_cannot_escape_evidence_root(self):
        with tempfile.NamedTemporaryFile(mode="w") as external:
            external.write("outside")
            external.flush()
            mapping_path = self.data / "ssh-evidence.json"
            mapping = json.loads(mapping_path.read_text())
            mapping[self.event_id] = {
                "raw_refs": [{"path": external.name, "line": 1}],
                "raw_sha256": hashlib.sha256(b"outside").hexdigest(),
            }
            mapping_path.write_text(json.dumps(mapping))
            result = self.new_client().get(f"{self.route}/evidence/{self.event_id}")
            self.assertEqual(result.status_code, 409)
            self.assertNotIn("outside", result.text)

    def test_bad_batch_reports_error_without_hiding_saved_cases(self):
        self.assertEqual(self.client.post(self.route + "/case").status_code, 201)
        (self.data / "ssh-alerts.jsonl").write_text("{bad")
        restarted = self.new_client()
        self.assertEqual(restarted.get("/api/alerts").status_code, 503)
        self.assertEqual(restarted.get("/api/cases").json()["total"], 1)

    def test_observations_are_visible_without_becoming_alerts_or_cases(self):
        event_id = self.event_id
        observation = {
            **self.alert, "alert_id": "below-threshold", "summary": "A signal worth retaining.",
            "limitation": "The signal alone does not establish compromise.",
            "risk_score": 1, "alert_threshold": 4, "signals": {"example": [event_id]},
            "disposition": "observation",
        }
        (self.data / "ssh-alerts.jsonl").write_text("")
        (self.data / "ssh-investigations.jsonl").write_text("")
        (self.data / "ssh-observations.jsonl").write_text(json.dumps(observation) + "\n")
        client = self.new_client()
        self.assertEqual(client.get("/api/alerts").json()["total"], 0)
        self.assertEqual(client.get("/api/observations").json(), {"items": [observation], "total": 1})
        endpoint = "/api/observations/below-threshold"
        self.assertEqual(client.get(endpoint).json()["alert"], observation)
        self.assertEqual(client.get(f"{endpoint}/evidence/{event_id}").json()["raw_ref"]["line"], 11)
        self.assertEqual(client.get(f"{endpoint}/evidence/unrelated").status_code, 404)
        self.assertEqual(client.post("/api/alerts/below-threshold/case").status_code, 404)
        self.assertEqual(client.get("/api/cases").json()["total"], 0)

    def test_shadow_published_batch_refreshes_without_opening_cases(self):
        shadow = self.root / "shadow"
        batches = shadow / "batches"
        batches.mkdir(parents=True)
        client = TestClient(create_app(self.data, self.db, self.root, shadow_dir=shadow))
        self.addCleanup(client.close)
        self.assertEqual(client.get("/api/status").json()["state"], "waiting")
        self.assertEqual(client.get("/api/alerts").json()["total"], 0)
        first = batches / "shadow-first"
        shutil.copytree(self.data, first)
        (first / "shadow-status.json").write_text(json.dumps({"mode": "shadow", "batch": first.name}))
        marker = shadow / ".latest-batch"
        marker.write_text(first.name)
        self.assertEqual(client.get("/api/alerts").json()["total"], 1)
        self.assertEqual(client.post(self.route + "/case").status_code, 409)
        self.assertEqual(client.get(f"{self.route}/evidence/{self.event_id}").status_code, 200)
        second = batches / "shadow-second"
        shutil.copytree(first, second)
        (second / "ssh-alerts.jsonl").write_text("")
        (second / "ssh-investigations.jsonl").write_text("")
        (second / "shadow-status.json").write_text(json.dumps({"mode": "shadow", "batch": second.name}))
        marker.write_text(second.name)
        self.assertEqual(client.get("/api/alerts").json()["total"], 0)
        self.assertEqual(client.get("/api/status").json()["batch"], second.name)
        marker.write_text("shadow-incomplete")
        self.assertEqual(client.get("/api/status").json()["state"], "stale")
        self.assertEqual(client.get("/api/status").json()["batch"], second.name)
        self.assertEqual(client.get("/api/cases").json()["total"], 0)

    def test_ai_investigation_is_saved_independently_of_deterministic_finding(self):
        from noxalyt.slm.investigate import validate_decision

        class FakeClient:
            def investigate(self, model, packet):
                event = packet["events"][0]
                decision = validate_decision({
                    "verdict": "review", "risk": "medium", "limitations": ["Identity is unverified."],
                    "claims": [{"kind": event["kind"], "text": "Observed a login failure.",
                                "evidence_ids": [event["evidence_id"]]}],
                }, packet)
                return {"decision": decision, "metrics": {"model": model, "source": "test", "elapsed_s": 0}}

        with TestClient(create_app(self.data, self.db, self.root, slm_client=FakeClient())) as client:
            opened = client.post(self.route + "/case")
            case_route = opened.headers["Location"]
            before = client.get(case_route).json()["investigation"]
            endpoint = case_route + "/slm-investigations"
            self.assertEqual(client.post(endpoint).status_code, 202)
            self.assertEqual(client.get(case_route).json()["investigation"], before)
        reopened = self.new_client().get(endpoint).json()["items"]
        self.assertEqual(len(reopened), 1)
        self.assertEqual(reopened[0]["state"], "complete")
        self.assertEqual(reopened[0]["result"]["decision"]["verdict"], "review")
        self.assertEqual(reopened[0]["result"]["decision"]["next_step"], "request_analyst_review")
        metrics = reopened[0]["result"]["metrics"]
        self.assertEqual(metrics["model_alias"], "mist")
        self.assertEqual(metrics["model_config_id"], "model:mist:v1")
        self.assertEqual(metrics["runtime_backend"], "ollama")
        self.assertTrue(metrics["serving_config_id"].startswith("serving:ollama:mist:"))
