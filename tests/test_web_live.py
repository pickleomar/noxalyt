"""Exercise the journal with real filesystem appends, renames and restarts."""

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.web_batch import load_inputs
from noxalyt.detection.web_signals import SessionRiskPolicy
from noxalyt.ingest.web import normalize
from noxalyt.ingest.web_live import WebJournal


def line(service, request, second, **fields):
    return (json.dumps({
        "timestamp": f"2026-12-17T01:00:{second:02d}Z", "service": service,
        "request_id": request, **fields,
    }) + "\n").encode()


class WebLiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.run = self.root / "example"
        self.raw = self.run / "raw"
        self.raw.mkdir(parents=True)
        self.proxy = self.raw / "nginx.jsonl"
        self.app = self.raw / "application.jsonl"

    def journal(self, tenant="customer-a", deployment="north"):
        return WebJournal(self.run, tenant, deployment, evidence_root=self.root)

    def load(self, snapshot):
        return load_inputs((snapshot / "web-events.jsonl").read_bytes(),
                           (snapshot / "web-evidence.json").read_bytes())

    def test_restart_keeps_partial_line_duplicate_refs_and_late_records(self):
        proxy = line("web-nginx", "request", 30, status=200)
        older_app = line("web-app", "request", 10, event_type="login_success")
        self.proxy.write_bytes(proxy + proxy[:14])
        collector = self.journal()
        self.assertEqual(collector.poll()["read"], 1)
        self.assertEqual(self.journal().poll(), {})
        with self.proxy.open("ab") as output:
            output.write(proxy[14:])
        self.app.write_bytes(older_app)
        collector = self.journal()
        self.assertEqual(collector.poll()["read"], 2)
        self.assertEqual(collector.poll(), {})
        snapshot, manifest = collector.snapshot()
        events, index = self.load(snapshot)
        self.assertEqual(manifest["events"], 2)
        # Replaying identical content shares an ID but both raw positions are kept.
        with patch("noxalyt.ingest.web.ROOT", self.root):
            batch_ids = {e["event_id"] for e in normalize([self.proxy, self.app])}
        self.assertEqual(set(events), batch_ids)
        proxy_event = next(event for event in events.values() if event["service"] == "web-nginx")
        self.assertEqual([ref["line"] for ref in index[proxy_event["event_id"]]["raw_refs"]], [1, 2])
        self.assertIn("01:00:10Z", [event["timestamp"][-9:] for event in events.values()])
        self.assertEqual(proxy_event["tenant_id"], "customer-a")
        self.assertEqual(proxy_event["deployment_id"], "north")

    def test_rotation_drains_renamed_stream_even_across_restart(self):
        self.proxy.write_bytes(line("web-nginx", "one", 1))
        self.assertEqual(self.journal().poll()["read"], 1)
        renamed = self.proxy.with_suffix(".jsonl.1")
        self.proxy.rename(renamed)
        with renamed.open("ab") as output:
            output.write(line("web-nginx", "two", 2))
        self.proxy.write_bytes(line("web-nginx", "three", 3))
        self.assertEqual(self.journal().poll()["read"], 2)
        with renamed.open("ab") as output:
            output.write(line("web-nginx", "late-old-writer", 4))
        self.assertEqual(self.journal().poll()["read"], 1)
        journal = self.journal()
        self.assertEqual(journal.poll(), {})
        snapshot, _ = journal.snapshot()
        events, _ = self.load(snapshot)
        self.assertEqual({event["request_id"] for event in events.values()},
                         {"one", "two", "three", "late-old-writer"})

    def test_truncation_does_not_rewrite_archived_evidence(self):
        original = line("web-app", "original", 1, event_type="login_success")
        self.app.write_bytes(original)
        journal = self.journal()
        journal.poll()
        previous, _ = journal.snapshot()
        old_events, _ = self.load(previous)
        old, = old_events.values()
        # Rewrite past the previous offset. Size alone would miss this copy-truncate.
        self.app.write_bytes(line("web-app", "replacement", 2, event_type="login_success",
                                  filler="x" * 300) + b"{bad json}\n")
        counts = self.journal().poll()
        self.assertEqual((counts["notices"], counts["read"], counts["rejected"]), (1, 2, 1))
        snapshot, report = journal.snapshot()
        self.assertEqual(report["events"], 2)
        self.assertEqual(report["rejected_records"], 1)
        raw_path = self.root / old["raw_ref"]["path"]
        self.assertEqual(raw_path.read_bytes().splitlines()[0], original.rstrip(b"\n"))
        self.assertEqual(hashlib.sha256(original.rstrip(b"\n")).hexdigest(), old["raw_sha256"])
        self.assertEqual(report["rejected_refs"][0]["line"], 3)
        self.assertIn("truncated", report["notices"][0]["message"])

    def test_interrupted_transaction_never_advances_cursor_past_raw_record(self):
        self.proxy.write_bytes(line("web-nginx", "one", 1) + line("web-nginx", "two", 2))
        journal = self.journal()
        with patch("noxalyt.ingest.web_live.normalize_record", side_effect=[None, RuntimeError("stop")]):
            with self.assertRaisesRegex(RuntimeError, "stop"):
                journal.poll()
        with sqlite3.connect(journal.database) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM records").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM checkpoints").fetchone()[0], 0)
        self.assertEqual(self.journal().poll()["read"], 2)

    def test_scope_cannot_join_reused_request_or_session(self):
        app_fields = {"actor": "operator", "session_sha256": "logical-session"}
        self.app.write_bytes(line("web-app", "login", 1, event_type="login_success",
                                  auth_method="session", outcome="success", **app_fields))
        journal = self.journal()
        journal.poll()
        snapshot, _ = journal.snapshot()
        first, _ = self.load(snapshot)
        self.app.write_bytes(line("web-app", "change", 2, event_type="session_user_agent_changed",
                                  previous_user_agent_sha256="old", current_user_agent_sha256="new",
                                  **app_fields))
        for tenant, deployment in (("customer-b", "north"), ("customer-a", "south")):
            other = self.journal(tenant, deployment)
            self.assertNotEqual(other.database, journal.database)
            other.poll()
            other_snapshot, _ = other.snapshot()
            events, _ = self.load(other_snapshot)
            candidates, _ = SessionRiskPolicy().evaluate([*first.values(), *events.values()])
            self.assertEqual(candidates, [])
