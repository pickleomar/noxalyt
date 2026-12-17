"""Turn saved SSH captures into indexed evidence, alerts and investigations."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from labs.ssh.normalize import normalize
from noxalyt.detection.ssh_bruteforce import detect
from noxalyt.investigation import investigate_ssh


def run(captures, output_dir):
    outputs = {name: output_dir / f"ssh-{name}.{extension}"
               for name, extension in [("events", "jsonl"), ("alerts", "jsonl"),
                                       ("evidence", "json"), ("investigations", "jsonl")]}
    if {p.resolve() for p in captures} & {p.resolve() for p in outputs.values()}:
        raise ValueError("outputs must not overwrite raw captures")

    # Prepare the full batch before writing any output.
    unique = {}
    evidence = {}
    for event in normalize(captures):
        event_id = event["event_id"]
        unique.setdefault(event_id, event)
        entry = evidence.setdefault(event_id, {"raw_sha256": event["raw_sha256"],
                                               "raw_refs": []})
        if event["raw_ref"] not in entry["raw_refs"]:
            entry["raw_refs"].append(event["raw_ref"])
    events = list(unique.values())
    alerts = detect(events)
    investigations = [investigate_ssh(alert, unique, evidence, ROOT) for alert in alerts]
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, records in [("events", events), ("alerts", alerts), ("investigations", investigations)]:
        outputs[name].write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    outputs["evidence"].write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return events, alerts, outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=["ssh"])
    parser.add_argument("captures", nargs="*", type=Path,
                        help="saved captures; defaults to the two SSH lab samples")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "data/samples")
    args = parser.parse_args()
    captures = args.captures or [ROOT / "labs/ssh/samples/baseline.txt",
                                 ROOT / "labs/ssh/samples/login-sequence.txt"]
    try:
        events, alerts, outputs = run(captures, args.output_dir)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"SSH: {len(events)} events -> {len(alerts)} alerts")
    for name, path in outputs.items():
        print(f"{name}: {path}")


if __name__ == "__main__":
    main()
