"""Package stored web observations, alerts, and findings for analyst review."""

import json

from noxalyt.detection.ssh_bruteforce import read_events
from noxalyt.detection.web_batch import load_inputs
from noxalyt.investigation import investigate_web
from noxalyt.paths import ROOT, check_outputs


def build_web_review(normalized_dir, detection_dir, output_dir, evidence_root=ROOT):
    alerts_path = detection_dir / "web-alerts.jsonl"
    observations_path = alerts_path.with_name("web-observations.jsonl")
    events_path = normalized_dir / "web-events.jsonl"
    evidence_path = normalized_dir / "web-evidence.json"
    outputs = {"alerts": output_dir / "web-alerts.jsonl",
               "evidence": output_dir / "web-evidence.json",
               "investigations": output_dir / "web-investigations.jsonl",
               "observations": output_dir / "web-observations.jsonl"}
    check_outputs([alerts_path, observations_path, events_path, evidence_path], outputs)
    events, evidence = load_inputs(events_path.read_bytes(), evidence_path.read_bytes())
    alerts = list(read_events([alerts_path]))
    observations = list(read_events([observations_path])) if observations_path.exists() else []
    captures = {}
    findings = [investigate_web(alert, events, evidence, evidence_root, captures=captures)
                for alert in alerts]
    output_dir.mkdir(parents=True, exist_ok=True)
    outputs["alerts"].write_text("".join(json.dumps(alert) + "\n" for alert in alerts), encoding="utf-8")
    outputs["investigations"].write_text("".join(json.dumps(finding) + "\n" for finding in findings),
                                        encoding="utf-8")
    outputs["observations"].write_text("".join(json.dumps(row) + "\n" for row in observations), encoding="utf-8")
    cited = {event_id: evidence[event_id] for alert in [*alerts, *observations] for event_id in alert["evidence_ids"]
             if event_id in evidence}
    outputs["evidence"].write_text(json.dumps(cited, indent=2) + "\n", encoding="utf-8")
    return findings, outputs

