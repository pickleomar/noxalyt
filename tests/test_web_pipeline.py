import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.ingest.web_capture import generate
from noxalyt.pipeline import run_web


class WebPipelineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        root_patch = patch("noxalyt.ingest.web.ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)
        self.proxy = self.root / "nginx.jsonl"
        self.app = self.root / "application.jsonl"
        self.proxy.write_text("\n".join(
            json.dumps({"timestamp": "2026-12-16T22:01:00+01:00", "service": "web-nginx",
                        "request_id": request_id, "status": 200})
            for request_id in ("health", "store")) + "\n")
        self.app.write_text(json.dumps({
            "timestamp": "2026-12-16T21:01:00.123456789Z", "service": "web-app",
            "event_type": "session_created", "actor": None, "request_id": "store",
        }) + "\n")

    def test_replay_preserves_ids_and_maps_original_records(self):
        captures = [self.proxy, self.app]
        before = [path.read_bytes() for path in captures]
        events, outputs = run_web(captures, self.root, {"/healthz": "health", "/": "store"})
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["event_type"], "http_access")
        self.assertEqual(events[0]["timestamp"], "2026-12-16T21:01:00Z")
        self.assertEqual(events[-1]["timestamp"], "2026-12-16T21:01:00.123456789Z")
        self.assertEqual(events[1]["request_id"], events[2]["request_id"])
        self.assertNotEqual(events[1]["event_id"], events[2]["event_id"])
        copy = self.root / "copy.jsonl"
        copy.write_text("\n" + self.app.read_text())
        replay, _ = run_web([*captures, copy], self.root)
        self.assertEqual(replay, events)
        self.assertEqual([path.read_bytes() for path in captures], before)
        evidence = json.loads(outputs["evidence"].read_text())
        refs = evidence[events[-1]["event_id"]]["raw_refs"]
        self.assertEqual(refs, [{"path": "application.jsonl", "line": 1}, {"path": "copy.jsonl", "line": 2}])
        for event in events:
            entry = evidence[event["event_id"]]
            for ref in entry["raw_refs"]:
                line = (self.root / ref["path"]).read_text().splitlines()[ref["line"] - 1]
                self.assertEqual(hashlib.sha256(line.encode()).hexdigest(), entry["raw_sha256"])

    def test_wrong_run_and_invalid_capture_leave_existing_output_intact(self):
        output = self.root / "web-events.jsonl"
        output.write_text("prior batch")
        with self.assertRaisesRegex(ValueError, "not found"):
            run_web([self.proxy, self.app], self.root, {"/healthz": "health", "/": "different"})
        self.app.write_text("{broken\n")
        with self.assertRaisesRegex(ValueError, r"application.jsonl:1"):
            run_web([self.proxy, self.app], self.root)
        self.assertEqual(output.read_text(), "prior batch")

    def test_generator_only_requests_health_and_storefront(self):
        with patch("noxalyt.ingest.web_capture.HTTPConnection") as factory:
            connection = factory.return_value
            connection.getresponse.return_value.status = 200
            connection.getresponse.return_value.getheader.side_effect = ["health", "store"]
            self.assertEqual(generate(8081), {"/healthz": "health", "/": "store"})
            factory.assert_called_once_with("127.0.0.1", 8081, timeout=5)
            self.assertEqual([call.args for call in connection.request.call_args_list],
                             [("GET", "/healthz"), ("GET", "/")])
            connection.close.assert_called_once()
