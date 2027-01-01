import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from apps.api.auth import LocalAuth
from apps.api.main import ROOT, create_app
from apps.api.serving_manager import ServingManager, SETTINGS_KEY
from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.contracts import WorkflowConfig
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SqliteStateStore


class ServingApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.data = self.base / "batch"
        self.data.mkdir()
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.db = self.base / "cases.sqlite3"
        self.store = SqliteStateStore(self.db)

        self.profiles = self.base / "profiles"
        self.profiles.mkdir()
        (self.profiles / "fake.json").write_text(json.dumps({
            "provider": "fake", "alias": "mist", "context": 4096, "output_tokens": 512,
            "served_model": "/private/operator-model-path",
        }), encoding="utf-8")
        (self.profiles / "fake-phi.json").write_text(json.dumps({
            "provider": "fake", "alias": "phi", "context": 4096, "output_tokens": 512,
            "served_model": "/private/operator-model-path",
        }), encoding="utf-8")
        (self.profiles / "bad.json").write_text("{not json", encoding="utf-8")
        outside = self.base / "outside.json"
        outside.write_text(json.dumps({
            "provider": "fake", "alias": "mist", "context": 4096, "output_tokens": 512,
            "timeout": 117,
        }), encoding="utf-8")
        (self.profiles / "link.json").symlink_to(outside)
        self.default = self.profiles / "fake.json"

        self.auth = LocalAuth.from_mapping({
            "viewer-token": {"actor": "viewer-1", "role": "viewer"},
            "analyst-token": {"actor": "analyst-1", "role": "analyst"},
            "admin-token": {"actor": "admin-1", "role": "admin"},
        })
        self.viewer = {"Authorization": "Bearer viewer-token"}
        self.analyst = {"Authorization": "Bearer analyst-token"}
        self.admin = {"Authorization": "Bearer admin-token"}
        self.manager = ServingManager(self.profiles, self.default, store=self.store)
        self.client = self.new_client(self.manager)
        self.addCleanup(self.client.close)

    def new_client(self, manager):
        client = TestClient(create_app(
            self.data, self.db, ROOT,
            web_dir=self.base / "missing-web",
            state_store=self.store,
            retrieval_service=FakeRetrievalService(),
            auth=self.auth,
            serving_manager=manager,
        ))
        self.addCleanup(client.close)
        return client

    def open_case(self, client=None):
        response = (client or self.client).post(
            f"/api/alerts/{self.alert['alert_id']}/case", headers=self.analyst)
        self.assertEqual(response.status_code, 201)
        return response.json()["case_id"]

    def test_role_enforcement_listing_and_active_health(self):
        self.assertEqual(self.client.get("/api/serving/active").status_code, 401)
        self.assertEqual(self.client.get("/api/serving/profiles").status_code, 401)

        active = self.client.get("/api/serving/active", headers=self.viewer)
        self.assertEqual(active.status_code, 200)
        body = active.json()
        self.assertTrue(body["configured"])
        self.assertEqual(body["profile_id"], "fake")
        self.assertEqual(body["source"], "env")
        self.assertEqual(body["env_default_profile_id"], "fake")
        self.assertEqual(body["health"], {
            "reachable": True, "model_available": True, "ready": True,
            "detail": "Synthetic provider; no local server is required.",
        })
        self.assertEqual(len(body["fingerprint"]), 64)
        self.assertIn("serving:fake:mist", body["serving_config_id"])
        self.assertNotIn("served_model", body["profile"])
        self.assertNotIn("operator-model-path", json.dumps(body))
        self.assertNotIn("viewer-token", json.dumps(body))

        listing = self.client.get("/api/serving/profiles", headers=self.viewer)
        self.assertEqual(listing.status_code, 200)
        listing_body = listing.json()
        self.assertTrue(listing_body["configured"])
        by_id = {item["profile_id"]: item for item in listing_body["items"]}
        self.assertTrue(by_id["fake"]["valid"])
        self.assertTrue(by_id["fake"]["active"])
        self.assertTrue(by_id["fake-phi"]["valid"])
        self.assertFalse(by_id["fake-phi"]["active"])
        self.assertFalse(by_id["bad"]["valid"])
        self.assertFalse(by_id["link"]["valid"])
        self.assertNotIn("served_model", by_id["fake"])
        self.assertNotIn("outside", json.dumps(listing_body))
        self.assertNotIn("operator-model-path", json.dumps(listing_body))
        self.assertNotIn("viewer-token", json.dumps(listing_body))

        for headers in (self.viewer, self.analyst):
            self.assertEqual(self.client.post(
                "/api/serving/profile", json={"profile_id": "fake-phi"},
                headers=headers).status_code, 403)
            self.assertEqual(self.client.post(
                "/api/serving/reset", headers=headers).status_code, 403)
        audit = self.client.get(
            "/api/audit-events?run_id=serving-profile", headers=self.viewer).json()
        self.assertEqual(audit["total"], 0)

    def test_admin_switch_persists_audits_and_resets(self):
        for payload in (
            {"profile_id": "bad"},
            {"profile_id": "link"},
            {"profile_id": "missing"},
            {"profile_id": "../outside"},
            {"profile_id": "fake-phi", "extra": True},
            {},
        ):
            response = self.client.post("/api/serving/profile", json=payload, headers=self.admin)
            self.assertEqual(response.status_code, 422, payload)
        self.assertEqual(self.manager.current().profile_id, "fake")
        self.assertEqual(self.client.get(
            "/api/audit-events?run_id=serving-profile", headers=self.viewer).json()["total"], 0)

        changed = self.client.post(
            "/api/serving/profile", json={"profile_id": "fake-phi"}, headers=self.admin)
        self.assertEqual(changed.status_code, 200)
        changed_body = changed.json()
        self.assertEqual(changed_body["profile_id"], "fake-phi")
        self.assertEqual(changed_body["source"], "saved")
        self.assertTrue(changed_body["health"]["ready"])
        self.assertIn("serving:fake:phi", changed_body["serving_config_id"])
        self.assertNotIn("operator-model-path", json.dumps(changed_body))

        listing = self.client.get("/api/serving/profiles", headers=self.viewer).json()
        by_id = {item["profile_id"]: item for item in listing["items"]}
        self.assertTrue(by_id["fake-phi"]["active"])
        self.assertFalse(by_id["fake"]["active"])
        self.assertEqual(self.store.get_setting(SETTINGS_KEY), "fake-phi")

        audit = self.client.get(
            "/api/audit-events?run_id=serving-profile", headers=self.viewer).json()
        self.assertEqual(audit["total"], 1)
        event = audit["items"][0]
        self.assertEqual(event["event_type"], "serving.profile_changed")
        self.assertEqual(event["payload_ref"], "profile:fake-phi")
        self.assertEqual(event["payload"]["actor"], "admin-1")
        self.assertEqual(event["payload"]["selected"]["profile_id"], "fake-phi")
        self.assertEqual(event["payload"]["previous"]["profile_id"], "fake")
        audit_json = json.dumps(audit)
        self.assertNotIn("served_model", audit_json)
        self.assertNotIn("operator-model-path", audit_json)
        self.assertNotIn("admin-token", audit_json)

        restarted_store = SqliteStateStore(self.db)
        restarted_manager = ServingManager(self.profiles, self.default, store=restarted_store)
        self.assertEqual(restarted_manager.current().profile_id, "fake-phi")
        self.assertEqual(restarted_manager.current().source, "saved")
        restarted_client = self.new_client(restarted_manager)
        restarted_active = restarted_client.get(
            "/api/serving/active", headers=self.viewer).json()
        self.assertEqual(restarted_active["profile_id"], "fake-phi")
        self.assertEqual(restarted_active["source"], "saved")

        reset = self.client.post("/api/serving/reset", headers=self.admin)
        self.assertEqual(reset.status_code, 200)
        self.assertEqual(reset.json()["profile_id"], "fake")
        self.assertEqual(reset.json()["source"], "env")
        self.assertIsNone(self.store.get_setting(SETTINGS_KEY))
        audit = self.client.get(
            "/api/audit-events?run_id=serving-profile", headers=self.viewer).json()
        self.assertEqual([item["event_type"] for item in audit["items"]],
                         ["serving.profile_changed", "serving.profile_reset"])
        self.assertEqual(audit["items"][1]["payload_ref"], "profile:env-default")

        restarted_manager = ServingManager(
            self.profiles, self.default, store=SqliteStateStore(self.db))
        self.assertEqual(restarted_manager.current().profile_id, "fake")
        self.assertEqual(restarted_manager.current().source, "env")

    def test_workflow_snapshots_active_profile_and_resumes_original(self):
        case_id = self.open_case()
        initial_adapter = self.manager.current().adapter
        initial_default = initial_adapter.config(initial_adapter.profile.alias)

        started = self.client.post(
            f"/api/cases/{case_id}/workflow-runs",
            json={"retrieval_mode": "none"}, headers=self.analyst)
        self.assertEqual(started.status_code, 201)
        self.assertEqual(started.json()["config"]["model"], "mist")
        self.assertEqual(started.json()["config"]["serving_config_id"],
                         initial_default.serving_config_id)

        config = WorkflowConfig(
            model=initial_default.model_config.alias,
            prompt_version=initial_default.prompt_config.prompt_version,
            retrieval_mode="none",
            agent_mode="single",
            serving_config_id=initial_default.serving_config_id,
        )
        runner = StatefulWorkflowRunner(
            self.store, stop_after_node="rag", inference=initial_adapter)
        paused = runner.run(case_id, config, self.store.get_case(case_id),
                            FakeRetrievalService())
        self.assertEqual(paused.status, "paused")
        self.store.save_workflow_run(config, paused)

        switched = self.client.post(
            "/api/serving/profile", json={"profile_id": "fake-phi"}, headers=self.admin)
        self.assertEqual(switched.status_code, 200)
        phi_adapter = self.manager.current().adapter
        self.assertIn("serving:fake:phi",
                      phi_adapter.config(phi_adapter.profile.alias).serving_config_id)

        resumed = self.client.post(
            f"/api/workflow-runs/{paused.run_id}/resume", headers=self.analyst)
        self.assertEqual(resumed.status_code, 200)
        self.assertEqual(resumed.json()["status"], "completed")
        self.assertEqual(resumed.json()["config"]["model"], "mist")
        self.assertEqual(resumed.json()["config"]["serving_config_id"],
                         initial_default.serving_config_id)

        next_run = self.client.post(
            f"/api/cases/{case_id}/workflow-runs",
            json={"retrieval_mode": "none"}, headers=self.analyst)
        self.assertEqual(next_run.status_code, 201)
        self.assertEqual(next_run.json()["config"]["model"], "phi")
        self.assertIn("serving:fake:phi", next_run.json()["config"]["serving_config_id"])

    def test_resume_fails_closed_when_checkpoint_profile_is_gone(self):
        case_id = self.open_case()
        vanishing_path = self.profiles / "vanishing.json"
        vanishing_path.write_text(json.dumps({
            "provider": "fake", "alias": "mist", "context": 4096,
            "output_tokens": 512, "timeout": 119,
        }), encoding="utf-8")
        self.assertEqual(self.client.post(
            "/api/serving/profile", json={"profile_id": "vanishing"},
            headers=self.admin).status_code, 200)
        adapter = self.manager.current().adapter
        default = adapter.config(adapter.profile.alias)
        config = WorkflowConfig(
            model=default.model_config.alias,
            prompt_version=default.prompt_config.prompt_version,
            retrieval_mode="none",
            agent_mode="single",
            serving_config_id=default.serving_config_id,
        )
        runner = StatefulWorkflowRunner(
            self.store, stop_after_node="rag", inference=adapter)
        paused = runner.run(case_id, config, self.store.get_case(case_id),
                            FakeRetrievalService())
        self.assertEqual(paused.status, "paused")
        self.store.save_workflow_run(config, paused)
        vanishing_path.unlink()
        self.assertEqual(self.client.post(
            "/api/serving/profile", json={"profile_id": "fake-phi"},
            headers=self.admin).status_code, 200)
        blocked = self.client.post(
            f"/api/workflow-runs/{paused.run_id}/resume", headers=self.analyst)
        self.assertEqual(blocked.status_code, 409)
        self.assertIn("not available", blocked.json()["detail"].lower())
        still_paused = self.client.get(
            f"/api/workflow-runs/{paused.run_id}", headers=self.viewer).json()
        self.assertEqual(still_paused["status"], "paused")

    def test_slm_jobs_capture_active_profile_for_llmops(self):
        case_id = self.open_case()
        fake_fingerprint = self.manager.current().profile.fingerprint
        first = self.client.post(
            f"/api/cases/{case_id}/slm-investigations", headers=self.analyst)
        self.assertEqual(first.status_code, 202)
        job_run_id = first.json()["run_id"]
        saved = self.client.get(
            f"/api/cases/{case_id}/slm-investigations", headers=self.viewer).json()
        job = next(item for item in saved["items"] if item["run_id"] == job_run_id)
        self.assertEqual(job["state"], "complete")
        detail = self.client.get(
            f"/api/llmops/runs/{job_run_id}", headers=self.viewer).json()
        config = detail["config"]["config"]
        self.assertEqual(config["model_alias"], "mist")
        self.assertEqual(config["profile_sha256"], fake_fingerprint)
        self.assertIn("serving:fake:mist", config["serving_config_id"])

        self.assertEqual(self.client.post(
            "/api/serving/profile", json={"profile_id": "fake-phi"},
            headers=self.admin).status_code, 200)
        phi_fingerprint = self.manager.current().profile.fingerprint
        second = self.client.post(
            f"/api/cases/{case_id}/slm-investigations", headers=self.analyst)
        self.assertEqual(second.status_code, 202)
        detail2 = self.client.get(
            f"/api/llmops/runs/{second.json()['run_id']}", headers=self.viewer).json()
        config2 = detail2["config"]["config"]
        self.assertEqual(config2["model_alias"], "phi")
        self.assertEqual(config2["profile_sha256"], phi_fingerprint)
        self.assertIn("serving:fake:phi", config2["serving_config_id"])
        for record in (detail, detail2):
            serialized = json.dumps(record)
            self.assertNotIn("served_model", serialized)
            self.assertNotIn("operator-model-path", serialized)
            self.assertNotIn("analyst-token", serialized)

    def test_env_profile_wiring_and_startup_errors(self):
        env = {
            "NOXALYT_SERVING_PROFILE": str(self.default),
            "NOXALYT_SERVING_PROFILES_DIR": str(self.profiles),
            "NOXALYT_SHADOW_DIR": "",
            "NOXALYT_DATA_DIR": "",
            "NOXALYT_DATA_ROOT": "",
        }
        with patch.dict(os.environ, env, clear=False):
            app = create_app(
                self.data, self.db, ROOT,
                web_dir=self.base / "missing-web",
                retrieval_service=FakeRetrievalService(),
                auth=LocalAuth.disabled(),
            )
            self.assertIsNotNone(app.state.serving_manager)
            with TestClient(app) as client:
                active = client.get("/api/serving/active").json()
                self.assertEqual(active["profile_id"], "fake")
                self.assertTrue(active["configured"])

        bad_dir = dict(env, NOXALYT_SERVING_PROFILES_DIR=str(self.base / "missing"))
        with patch.dict(os.environ, bad_dir, clear=False):
            with self.assertRaises(ValueError) as raised:
                create_app(
                    self.data, self.db, ROOT,
                    web_dir=self.base / "missing-web",
                    retrieval_service=FakeRetrievalService(),
                    auth=LocalAuth.disabled(),
                )
            self.assertIn("NOXALYT_SERVING_PROFILES_DIR", str(raised.exception))

        bad_profile = dict(env, NOXALYT_SERVING_PROFILE=str(self.base / "missing.json"))
        with patch.dict(os.environ, bad_profile, clear=False):
            with self.assertRaises(ValueError) as raised:
                create_app(
                    self.data, self.db, ROOT,
                    web_dir=self.base / "missing-web",
                    retrieval_service=FakeRetrievalService(),
                    auth=LocalAuth.disabled(),
                )
            self.assertIn("NOXALYT_SERVING_PROFILE", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
