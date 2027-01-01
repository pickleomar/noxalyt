"""Publish read-only shadow evaluations from committed live telemetry."""

from datetime import datetime, timezone
import fcntl
import json
from pathlib import Path
from tempfile import mkdtemp

from noxalyt.detection.web_batch import run_detection
from noxalyt.detection.web_bursts import DEFAULT_RULES
from noxalyt.detection.web_semantics import DEFAULT_POLICY as DEFAULT_SEMANTIC_POLICY
from noxalyt.detection.web_signals import ADAPTERS, SessionRiskPolicy
from noxalyt.paths import atomic_binary_writer
from noxalyt.review import build_web_review


def detect_shadow_adapter(journal):
    """Choose the replay adapter from the capture's local provenance."""
    run_id = journal.source.parent.name.lower()
    if run_id.startswith("enpcs-"):
        return "enpcs"
    for name in ("nginx.jsonl", "application.jsonl"):
        try:
            with (journal.source / name).open("r", encoding="utf-8") as capture:
                for line in capture:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(row, dict):
                        return "enpcs" if row.get("scope") == "enpcs" else "market"
        except OSError:
            continue
    return "market"


class ShadowWorker:
    """Evaluate a scoped journal when its records or detection policy change."""

    def __init__(self, journal, policy=None, adapter=None):
        self.journal = journal
        self.policy = policy or SessionRiskPolicy()
        selected = adapter if adapter is not None else detect_shadow_adapter(journal)
        if selected not in ADAPTERS:
            raise ValueError(f"unknown web observation adapter: {selected}")
        self.adapter = selected
        self.directory = journal.directory / "shadow"
        self.batches = self.directory / "batches"
        self.batches.mkdir(parents=True, mode=0o700, exist_ok=True)

    def _previous(self):
        try:
            name = (self.directory / ".latest-batch").read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return {}
        batch = (self.batches / name).resolve()
        if not name or batch.parent != self.batches.resolve() or batch.name != name:
            raise ValueError("invalid shadow batch pointer")
        return json.loads((batch / "shadow-status.json").read_text(encoding="utf-8"))

    def publish_if_changed(self):
        with (self.directory / ".worker.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            previous = self._previous()
            policies = [
                self.policy.metadata,
                *(rule.metadata for rule in DEFAULT_RULES),
                *DEFAULT_SEMANTIC_POLICY.all_rule_metadata(),
            ]
            if (previous.get("revision") == self.journal.revision()
                    and previous.get("policies") == policies
                    and previous.get("adapter", "market") == self.adapter):
                return None
            snapshot, manifest = self.journal.snapshot()
            batch = Path(mkdtemp(prefix="shadow-", dir=self.batches))
            detection_dir = batch / "detection"
            _, report, _ = run_detection(snapshot, detection_dir, self.policy.window_seconds,
                                         self.adapter, alert_threshold=self.policy.alert_threshold)
            build_web_review(snapshot, detection_dir, batch, self.journal.root)
            status = {
                "mode": "shadow", "batch": batch.name, "snapshot": snapshot.name,
                "run_id": self.journal.source.parent.name,
                "tenant_id": manifest["tenant_id"], "deployment_id": manifest["deployment_id"],
                "adapter": self.adapter,
                "revision": manifest["revision"], "policy": self.policy.metadata, "policies": policies,
                "evaluated_at": datetime.now(timezone.utc).isoformat(),
                "events": report["event_count"], "alerts": report["alert_count"],
                "observations": report["observation_count"], "coverage": report["coverage"],
                "rejected_records": manifest["rejected_records"],
                "source_notice_count": len(manifest["notices"]),
            }
            (batch / "shadow-status.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
            # A reader sees the previous complete batch or this complete batch.
            with atomic_binary_writer(self.directory / ".latest-batch") as marker:
                marker.write((batch.name + "\n").encode("utf-8"))
            return status
