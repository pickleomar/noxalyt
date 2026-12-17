"""Check pipeline handoffs, stable identities and evidence provenance."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from noxalyt.pipeline import run
from noxalyt.ingest.ssh import normalize
from noxalyt.investigation import investigate_ssh


class PipelineTests(unittest.TestCase):
    def test_replay_keeps_ids_and_every_alert_reference_resolves(self):
        captures = [ROOT / "data/samples/ssh/raw/baseline.txt",
                    ROOT / "data/samples/ssh/raw/login-sequence.txt"]
        with tempfile.TemporaryDirectory() as directory:
            events, alerts, outputs = run(captures, Path(directory))
            self.assertEqual((len(events), len(alerts)), (7, 1))
            before = {name: path.read_bytes() for name, path in outputs.items()}
            replay_events, replay_alerts, _ = run(captures * 2, Path(directory))
            self.assertEqual((events, alerts), (replay_events, replay_alerts))
            self.assertEqual(before, {name: path.read_bytes() for name, path in outputs.items()})
            index = json.loads(outputs["evidence"].read_text())
            for event_id in alerts[0]["evidence_ids"]:
                self.assertTrue(event_id.startswith("evt_"))
                entry = index[event_id]
                for ref in entry["raw_refs"]:
                    raw = (ROOT / ref["path"]).read_text().splitlines()[ref["line"] - 1]
                    self.assertEqual(hashlib.sha256(raw.encode()).hexdigest(), entry["raw_sha256"])
            self.assertTrue(alerts[0]["alert_id"].startswith("alt_"))
            findings = [json.loads(line) for line in outputs["investigations"].read_text().splitlines()]
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["status"], "confirmed")
            self.assertEqual(findings[0]["verified_failure_count"], 5)
            self.assertTrue(findings[0]["triggering_success_verified"])
            self.assertEqual(findings[0]["evidence_ids"], alerts[0]["evidence_ids"])
            self.assertEqual([entry["raw_ref"]["line"] for entry in findings[0]["timeline"]],
                             [1, 3, 5, 7, 9, 11])

    def test_investigation_discloses_missing_and_unverified_records(self):
        captures = [ROOT / "data/samples/ssh/raw/login-sequence.txt"]
        with tempfile.TemporaryDirectory() as directory:
            events, (alert,), outputs = run(captures, Path(directory))
            index = json.loads(outputs["evidence"].read_text())
            by_id = {event["event_id"]: event for event in events}
            missing_id, changed_ref_id, *_ = alert["evidence_ids"]
            del by_id[missing_id]
            finding = investigate_ssh(alert, by_id, index, ROOT)
            self.assertEqual(finding["status"], "insufficient_evidence")
            self.assertEqual(finding["verified_failure_count"], 4)
            self.assertTrue(finding["triggering_success_verified"])
            self.assertEqual(finding["missing_evidence_ids"], [missing_id])

            index[changed_ref_id]["raw_refs"][0]["line"] = 1
            finding = investigate_ssh(alert, by_id, index, ROOT)
            self.assertEqual(finding["unverified_evidence_ids"], [changed_ref_id])
            self.assertEqual(finding["verified_failure_count"], 3)
            self.assertNotIn(changed_ref_id, finding["evidence_ids"])

    def test_copy_and_line_shift_keep_identity_but_changes_do_not(self):
        original = ROOT / "data/samples/ssh/raw/login-sequence.txt"
        # Normalizer accepts only captures within the repository.
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            copied = Path(directory) / "renamed.txt"
            copied.write_text("ignored line\n" + original.read_text())
            old = list(normalize([original]))
            new = list(normalize([copied]))
            self.assertEqual([e["event_id"] for e in old], [e["event_id"] for e in new])
            self.assertEqual(new[0]["raw_ref"]["line"], old[0]["raw_ref"]["line"] + 1)
            copied.write_text(original.read_text().replace("reg-user", "another-user"))
            changed = list(normalize([copied]))
            self.assertNotEqual(old[0]["event_id"], changed[0]["event_id"])

    def test_pipeline_does_not_overwrite_capture(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            capture = Path(directory) / "ssh-events.jsonl"
            capture.write_text("original evidence")
            with self.assertRaises(ValueError):
                run([capture], Path(directory))
            self.assertEqual(capture.read_text(), "original evidence")


if __name__ == "__main__":
    unittest.main()
