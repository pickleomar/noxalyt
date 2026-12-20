"""Check quiet and late-arrival replay through the shadow publisher."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.ingest.web_live import WebJournal
from noxalyt.shadow import ShadowWorker


def record(service, request_id, second, **fields):
    return json.dumps({"service": service, "request_id": request_id,
                       "timestamp": f"2026-12-17T01:00:{second:02d}Z", **fields}) + "\n"


class ShadowWorkerTests(unittest.TestCase):
    def test_late_proxy_reclassifies_observation_without_replacing_earlier_batch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / "run"
            raw = run / "raw"
            raw.mkdir(parents=True)
            app = {"actor": "analyst", "session_sha256": "session"}
            (raw / "application.jsonl").write_text(
                record("web-app", "a", 1, event_type="login_success", outcome="success",
                       auth_method="session", **app)
                + record("web-app", "b", 2, event_type="session_user_agent_changed",
                         previous_user_agent_sha256="one", current_user_agent_sha256="two", **app)
                + record("web-app", "c", 3, event_type="session_user_agent_changed",
                         previous_user_agent_sha256="two", current_user_agent_sha256="three", **app)
            )
            proxy = raw / "nginx.jsonl"
            proxy.write_text(record("web-nginx", "a", 1, status=302, source_ip="192.0.2.1"))
            journal = WebJournal(run, "customer", "north", evidence_root=root)
            journal.poll()
            worker = ShadowWorker(journal)
            first = worker.publish_if_changed()
            self.assertEqual((first["alerts"], first["observations"]), (0, 2))
            first_batch = worker.batches / first["batch"]
            original = (first_batch / "web-observations.jsonl").read_bytes()
            self.assertIsNone(ShadowWorker(journal).publish_if_changed())

            with proxy.open("a") as output:
                output.write(record("web-nginx", "c", 3, status=200, source_ip="198.51.100.1"))
            journal.poll()
            second = worker.publish_if_changed()
            self.assertEqual((second["alerts"], second["observations"]), (1, 1))
            batch = worker.batches / second["batch"]
            finding = json.loads((batch / "web-investigations.jsonl").read_text())
            self.assertEqual(finding["status"], "confirmed")
            self.assertEqual(len(finding["evidence_ids"]), 5)
            self.assertEqual((first_batch / "web-observations.jsonl").read_bytes(), original)
            self.assertEqual((worker.directory / ".latest-batch").read_text().strip(), batch.name)
            self.assertIsNone(worker.publish_if_changed())
